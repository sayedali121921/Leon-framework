#include "sandbox.hpp"

#include <stdexcept>

#ifdef __unix__
#include <chrono>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <pthread.h>
#include <thread>
#include <unistd.h>

namespace {

void set_limits(int timeout_sec, long max_mem_mb) {
    const rlim_t memory_bytes = static_cast<rlim_t>(max_mem_mb) * 1024 * 1024;
    const rlimit memory_limit{memory_bytes, memory_bytes};
    const rlimit cpu_limit{static_cast<rlim_t>(timeout_sec), static_cast<rlim_t>(timeout_sec)};
    if (setrlimit(RLIMIT_AS, &memory_limit) != 0 || setrlimit(RLIMIT_CPU, &cpu_limit) != 0) {
        _exit(126);
    }
}

ssize_t write_without_sigpipe(int fd, const char* data, std::size_t size) {
    sigset_t blocked_signals;
    sigset_t previous_signals;
    sigemptyset(&blocked_signals);
    sigaddset(&blocked_signals, SIGPIPE);
    if (pthread_sigmask(SIG_BLOCK, &blocked_signals, &previous_signals) != 0) {
        errno = EIO;
        return -1;
    }

    sigset_t pending_signals;
    sigpending(&pending_signals);
    const bool sigpipe_was_pending = sigismember(&pending_signals, SIGPIPE) == 1;
    const ssize_t written = write(fd, data, size);
    const int write_error = errno;
    if (written < 0 && write_error == EPIPE && !sigpipe_was_pending) {
        const timespec no_wait{0, 0};
        sigtimedwait(&blocked_signals, nullptr, &no_wait);
    }
    pthread_sigmask(SIG_SETMASK, &previous_signals, nullptr);
    errno = write_error;
    return written;
}

}

std::string RlimitSandbox::execute(
    const std::vector<std::string>& cmd,
    int timeout_sec,
    long max_mem_mb,
    const std::string& input_data
) {
    if (cmd.empty() || timeout_sec < 1 || max_mem_mb < 16) {
        throw std::invalid_argument("invalid sandbox command or limits");
    }

    int pipe_fd[2];
    if (pipe(pipe_fd) != 0) {
        throw std::runtime_error("unable to create sandbox output pipe");
    }
    int input_pipe[2];
    if (pipe(input_pipe) != 0) {
        close(pipe_fd[0]);
        close(pipe_fd[1]);
        throw std::runtime_error("unable to create sandbox input pipe");
    }

    const pid_t child = fork();
    if (child < 0) {
        close(pipe_fd[0]);
        close(pipe_fd[1]);
        close(input_pipe[0]);
        close(input_pipe[1]);
        throw std::runtime_error("unable to fork sandbox child");
    }
    if (child == 0) {
        close(pipe_fd[0]);
        close(input_pipe[1]);
        if (dup2(input_pipe[0], STDIN_FILENO) < 0) {
            _exit(126);
        }
        close(input_pipe[0]);
        if (dup2(pipe_fd[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        close(pipe_fd[1]);
        set_limits(timeout_sec, max_mem_mb);
        std::vector<char*> argv;
        argv.reserve(cmd.size() + 1);
        for (const std::string& argument : cmd) {
            argv.push_back(const_cast<char*>(argument.c_str()));
        }
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }

    close(pipe_fd[1]);
    close(input_pipe[0]);
    const int input_flags = fcntl(input_pipe[1], F_GETFL, 0);
    if (input_flags < 0 || fcntl(input_pipe[1], F_SETFL, input_flags | O_NONBLOCK) < 0) {
        close(input_pipe[1]);
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        close(pipe_fd[0]);
        throw std::runtime_error("unable to configure sandbox input pipe");
    }
    std::size_t input_offset = 0;
    const int existing_flags = fcntl(pipe_fd[0], F_GETFL, 0);
    if (existing_flags >= 0) {
        fcntl(pipe_fd[0], F_SETFL, existing_flags | O_NONBLOCK);
    }

    std::string output;
    char buffer[4096];
    int wait_status = 0;
    bool exited = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    while (!exited) {
        pollfd descriptors[2] = {
            {pipe_fd[0], static_cast<short>(POLLIN | POLLHUP), 0},
            {input_pipe[1], static_cast<short>(input_offset < input_data.size() ? POLLOUT : 0), 0},
        };
        const nfds_t descriptor_count = input_offset < input_data.size() ? 2 : 1;
        poll(descriptors, descriptor_count, 25);

        if (descriptor_count == 2 && descriptors[1].revents != 0) {
            if (descriptors[1].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                close(input_pipe[1]);
                input_pipe[1] = -1;
                input_offset = input_data.size();
            } else if (descriptors[1].revents & POLLOUT) {
                const std::size_t remaining = input_data.size() - input_offset;
                const std::size_t chunk_size = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
                const ssize_t count = write_without_sigpipe(
                    input_pipe[1], input_data.data() + input_offset, chunk_size
                );
                if (count > 0) {
                    input_offset += static_cast<std::size_t>(count);
                    if (input_offset == input_data.size()) {
                        close(input_pipe[1]);
                        input_pipe[1] = -1;
                    }
                } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    const int write_error = errno;
                    close(input_pipe[1]);
                    input_pipe[1] = -1;
                    input_offset = input_data.size();
                    if (write_error != EPIPE) {
                        kill(child, SIGKILL);
                        waitpid(child, nullptr, 0);
                        close(pipe_fd[0]);
                        throw std::runtime_error("unable to write sandbox input");
                    }
                }
            }
        }
        while (true) {
            const ssize_t count = read(pipe_fd[0], buffer, sizeof(buffer));
            if (count > 0) {
                output.append(buffer, static_cast<std::size_t>(count));
            } else {
                break;
            }
        }
        const pid_t status = waitpid(child, &wait_status, WNOHANG);
        if (status == child) {
            exited = true;
        } else if (status < 0) {
            close(pipe_fd[0]);
            throw std::runtime_error("unable to wait for sandbox child");
        } else if (std::chrono::steady_clock::now() >= deadline) {
            kill(child, SIGKILL);
            waitpid(child, &wait_status, 0);
            if (input_pipe[1] >= 0) {
                close(input_pipe[1]);
            }
            close(pipe_fd[0]);
            throw std::runtime_error("tool exceeded wall-clock timeout");
        }
    }
    if (input_pipe[1] >= 0) {
        close(input_pipe[1]);
    }
    while (true) {
        const ssize_t count = read(pipe_fd[0], buffer, sizeof(buffer));
        if (count > 0) {
            output.append(buffer, static_cast<std::size_t>(count));
        } else {
            break;
        }
    }
    close(pipe_fd[0]);
    if (!WIFEXITED(wait_status) || WEXITSTATUS(wait_status) != 0) {
        throw std::runtime_error("sandboxed tool exited unsuccessfully");
    }
    return output;
}

#else

std::string RlimitSandbox::execute(
    const std::vector<std::string>&,
    int,
    long,
    const std::string&
) {
    throw std::runtime_error("native rlimit sandbox is supported only on POSIX hosts");
}

#endif
