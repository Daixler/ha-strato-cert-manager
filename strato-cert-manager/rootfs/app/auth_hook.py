#!/usr/bin/env python3
"""Certbot manual-auth-hook for Strato DNS.

Reads the Strato credentials for the current run from environment variables
(set by certbot_runner.py per certificate/account) and creates the
``_acme-challenge`` TXT record.
"""
import os
import sys
import time

from certbotstratoapi import CertbotStratoApi


def main():
    username = os.environ.get("STRATO_USERNAME")
    password = os.environ.get("STRATO_PASSWORD")
    totp_secret = os.environ.get("STRATO_TOTP_SECRET") or None
    totp_devicename = os.environ.get("STRATO_TOTP_DEVICENAME") or None
    waiting_time = int(os.environ.get("STRATO_WAITING_TIME", "0") or "0")
    api_url = os.environ.get("STRATO_API_URL") or None

    strato = CertbotStratoApi(api_url)
    if not strato.login(username, password, totp_secret, totp_devicename):
        print("ERROR: Strato login not accepted.")
        sys.exit(1)
    strato.get_package_id()
    strato.get_txt_records()
    strato.set_amce_record()
    strato.push_txt_records()
    # Give the DNS server time to publish the record before certbot verifies.
    time.sleep(waiting_time)


if __name__ == "__main__":
    main()
