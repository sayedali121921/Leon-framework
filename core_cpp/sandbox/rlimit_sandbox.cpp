#include "sandbox.hpp"

#include <stdexcept>

#ifdef __unix__
#include <chrono>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#endif

std::string RlimitSandbox::execute(const std::vector<std::string>& cmd, int timeout_sec, long max_mem_mb) {
    if (cmd.empty() || timeout_sec < 1 || max_mem_mb < 16) {
        throw std::invalid_argument("non-empty command, positive timeout, and at least 16 MiB are required");
    }
#ifdef __unix__
    int pipe_fd[2];
    if (pipe(pipe_fd) != 0) throw std::runtime_error("failed to create output pipe");
    pid_t child = fork();
    if (child < 0) {
        close(pipe_fd[0]); close(pipe_fd[1]);
        throw std::runtime_error("fork failed");
    }
    if (child == 0) {
        close(pipe_fd[0]);
        dup2(pipe_fd[1], STDOUT_FILENO);
        dup2(pipe_fd[1], STDERR_FILENO);
        close(pipe_fd[1]);
        rlimit memory{static_cast<rlim_t>(max_mem_mb) * 1024 * 1024, static_cast<rlim_t>(max_mem_mb) * 1024 * 1024};
        rlimit cpu{static_cast<rlim_t>(timeout_sec), static_cast<rlim_t>(timeout_sec)};
        if (setrlimit(RLIMIT_AS, &memory) != 0 || setrlimit(RLIMIT_CPU, &cpu) != 0) _exit(126);
        std::vector<char*> argv;
        argv.reserve(cmd.size() + 1);
        for (const auto& arg : cmd) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }
    close(pipe_fd[1]);
    int flags = fcntl(pipe_fd[0], F_GETFL, 0);
    fcntl(pipe_fd[0], F_SETFL, flags | O_NONBLOCK);
    std::string output;
    int status = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    bool done = false;
    while (!done) {
        char buffer[4096];
        ssize_t count;
        while ((count = read(pipe_fd[0], buffer, sizeof(buffer))) > 0) output.append(buffer, static_cast<size_t>(count));
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) done = true;
        else if (waited < 0) { close(pipe_fd[0]); throw std::runtime_error("waitpid failed"); }
        else if (std::chrono::steady_clock::now() >= deadline) {
            kill(child, SIGKILL);
            waitpid(child, &status, 0);
            close(pipe_fd[0]);
            throw std::runtime_error("sandbox wall-clock timeout");
        } else std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    char buffer[4096];
    ssize_t count;
    while ((count = read(pipe_fd[0], buffer, sizeof(buffer))) > 0) output.append(buffer, static_cast<size_t>(count));
    close(pipe_fd[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) throw std::runtime_error("sandboxed tool failed: " + output);
    return output;
#else
    throw std::runtime_error("native RLIMIT sandbox is only available on POSIX systems; use python_fallback on Windows");
#endif
}

