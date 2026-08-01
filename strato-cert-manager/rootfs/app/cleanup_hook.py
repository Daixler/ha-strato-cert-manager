#!/usr/bin/env python3
"""Certbot manual-cleanup-hook for Strato DNS.

Removes the ``_acme-challenge`` TXT record created by auth_hook.py.
"""
import os
import sys

from certbotstratoapi import CertbotStratoApi


def main():
    username = os.environ.get("STRATO_USERNAME")
    password = os.environ.get("STRATO_PASSWORD")
    totp_secret = os.environ.get("STRATO_TOTP_SECRET") or None
    totp_devicename = os.environ.get("STRATO_TOTP_DEVICENAME") or None
    api_url = os.environ.get("STRATO_API_URL") or None

    strato = CertbotStratoApi(api_url)
    if not strato.login(username, password, totp_secret, totp_devicename):
        print("ERROR: Strato login not accepted.")
        sys.exit(1)
    strato.get_package_id()
    strato.get_txt_records()
    strato.reset_amce_record()
    strato.push_txt_records()


if __name__ == "__main__":
    main()
