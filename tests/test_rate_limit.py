import unittest

from framework.api.main import SlidingWindowRateLimiter


class RateLimiterTests(unittest.TestCase):
    def test_limits_each_client_independently(self) -> None:
        limiter = SlidingWindowRateLimiter(maximum_requests=2, window_seconds=60)
        self.assertTrue(limiter.allow("client-a"))
        self.assertTrue(limiter.allow("client-a"))
        self.assertFalse(limiter.allow("client-a"))
        self.assertTrue(limiter.allow("client-b"))


if __name__ == "__main__":
    unittest.main()
