import unittest
import os
import sys
import json
import time

# Ensure project root is in sys.path
BASE_DIR = os.path.dirname(os.path.dirname(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from tools.db import (
    init_db, create_user, authenticate_user, soft_delete_user,
    toggle_user_active, toggle_user_role, log_scan_activity, get_all_users
)
from tools.security import sanitize_input, validate_file_upload, is_rate_limited
from tools.billing_engine import (
    init_billing_tables, get_user_subscription, check_and_increment_daily_quota,
    upgrade_user_subscription, SUBSCRIPTION_PLANS
)
from tools.analytics_engine import init_analytics_tables, global_search
from tools.logger import get_system_health

class TestAuthentication(unittest.TestCase):
    def setUp(self):
        init_db()

    def test_user_registration_and_authentication(self):
        test_user = f"testuser_{int(time.time())}"
        test_email = f"{test_user}@test.local"
        pass_str = "TestPass@123"

        # Register User
        reg_res = create_user(test_user, test_email, pass_str, role="user")
        self.assertTrue(reg_res["success"], f"Failed to register: {reg_res.get('error')}")

        # Authenticate User
        auth_res = authenticate_user(test_user, pass_str)
        self.assertTrue(auth_res["success"], "Authentication failed with correct password")
        self.assertEqual(auth_res["user"]["username"], test_user)

    def test_invalid_password_authentication(self):
        auth_res = authenticate_user("pankaj", "WrongPassword123!")
        self.assertFalse(auth_res["success"], "Authentication succeeded with wrong password")
        self.assertIn("Invalid Password", auth_res["error"])

class TestDatabaseModels(unittest.TestCase):
    def setUp(self):
        init_db()

    def test_soft_delete_user(self):
        test_user = f"softdel_{int(time.time())}"
        reg = create_user(test_user, f"{test_user}@test.local", "pass123")
        uid = reg["user_id"]

        # Soft Delete
        res = soft_delete_user(uid)
        self.assertTrue(res)

        # Ensure deleted user cannot authenticate
        auth = authenticate_user(test_user, "pass123")
        self.assertFalse(auth["success"])

class TestSecurityHardening(unittest.TestCase):
    def test_xss_sanitization(self):
        dirty_input = "<script>alert('XSS_ATTACK')</script>Hello & Welcome"
        cleaned = sanitize_input(dirty_input)
        self.assertNotIn("<script>", cleaned)
        self.assertIn("&amp;", cleaned)

    def test_file_upload_validation(self):
        class MockFile:
            def __init__(self, filename):
                self.filename = filename
            def seek(self, *args): pass
            def tell(self): return 100

        # Webshell should be rejected
        bad_file = MockFile("shell.php")
        val_bad = validate_file_upload(bad_file)
        self.assertFalse(val_bad["valid"])

        # Image file should be accepted
        good_file = MockFile("photo.jpg")
        val_good = validate_file_upload(good_file)
        self.assertTrue(val_good["valid"])

class TestMonetizationEngine(unittest.TestCase):
    def setUp(self):
        init_db()
        init_billing_tables()

    def test_subscription_plans(self):
        self.assertIn("free", SUBSCRIPTION_PLANS)
        self.assertIn("pro", SUBSCRIPTION_PLANS)
        self.assertIn("enterprise", SUBSCRIPTION_PLANS)

    def test_subscription_upgrade_and_invoice(self):
        test_user = f"bill_{int(time.time())}"
        reg = create_user(test_user, f"{test_user}@bill.local", "pass123")
        uid = reg["user_id"]

        upg = upgrade_user_subscription(uid, "pro", amount=29.0)
        self.assertTrue(upg["success"])
        self.assertIn("INV-", upg["invoice_number"])

        sub = get_user_subscription(uid)
        self.assertEqual(sub["tier"], "pro")

class TestSystemHealth(unittest.TestCase):
    def test_health_check(self):
        health = get_system_health()
        self.assertIn("status", health)
        self.assertEqual(health["status"], "HEALTHY")
        self.assertEqual(health["database"]["status"], "ONLINE")

if __name__ == "__main__":
    unittest.main(verbosity=2)
