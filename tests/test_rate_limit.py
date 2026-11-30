import unittest
from unittest.mock import patch

from framework.api.main import SlidingWindowRateLimiter


class RateLimiterTests(unittest.TestCase):
    def test_limits_each_client_independently(self) -> None:
        limiter = SlidingWindowRateLimiter(maximum_requests=2, window_seconds=60)
        self.assertTrue(limiter.allow_request("client-a"))
        self.assertTrue(limiter.allow_request("client-a"))
        self.assertFalse(limiter.allow_request("client-a"))
        self.assertTrue(limiter.allow_request("client-b"))

    def test_bounds_client_state_and_reclaims_expired_clients(self) -> None:
        limiter = SlidingWindowRateLimiter(maximum_requests=2, window_seconds=10, maximum_clients=1)
        with patch("framework.api.main.monotonic", side_effect=[0, 1, 11]):
            self.assertTrue(limiter.allow_request("client-a"))
            self.assertFalse(limiter.allow_request("client-b"))
            self.assertTrue(limiter.allow_request("client-b"))
        self.assertEqual(set(limiter._requests), {"client-b"})


if __name__ == "__main__":
    unittest.main()
