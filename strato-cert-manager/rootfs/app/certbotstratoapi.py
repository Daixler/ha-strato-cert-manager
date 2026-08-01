"""Certbot-Strato-API Class.

Vendored from https://github.com/Buxdehuda/strato-certbot (Unlicense / public
domain). Implements the Strato CustomerService web-interface automation that is
used by the certbot manual auth/cleanup hooks to set and remove the
``_acme-challenge`` TXT record for the DNS-01 challenge. Supports optional
two-factor authentication (TOTP).
"""

import os
import re
import time
import urllib

import pyotp
import requests
from bs4 import BeautifulSoup


class CertbotStratoApi:
    """Class to validate domains for Certbot with the dns-01 challenge."""

    def __init__(self, api_url=None):
        """Initialize the data structure."""
        if api_url is None:
            self.api_url = "https://www.strato.de/apps/CustomerService"
        else:
            self.api_url = api_url

        self.acme_challenge_label = "_acme-challenge"

        # Domain of the requested certificate; root-zone period and
        # acme-challenge label are removed.
        # _acme-challenge.subdomain.example.com. -> subdomain.example.com
        self.domain_name = re.sub(
            f"^{self.acme_challenge_label}\\.|\\.$", "", os.environ["CERTBOT_DOMAIN"]
        )
        # Second level domain: example.com
        self.second_level_domain_name = re.search(
            r"([\w-]+\.[\w-]+)$", self.domain_name
        ).group(1)
        # Subdomain: all parts under the second level domain
        self.subdomain = self.extract_subdomain()

        # TXT-Record key combination of acme-challenge label and subdomain
        self.txt_key = self.acme_challenge_label + (
            "" if len(self.subdomain) == 0 else "." + self.subdomain
        )
        self.txt_value = os.environ["CERTBOT_VALIDATION"]

        print(f"INFO: domain_name: {self.domain_name}")
        print(f"INFO: second_level_domain_name: {self.second_level_domain_name}")
        print(f"INFO: subdomain: {self.subdomain}")
        print(f"INFO: txt_key: {self.txt_key}")
        print(f"INFO: txt_value: {self.txt_value}")

        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:126.0) "
                "Gecko/20100101 Firefox/126.0"
            )
        }
        self.http_session = requests.session()
        self.http_session.headers.update(headers)

        self.session_id = ""
        self.package_id = 0
        self.records = []

    def login_2fa(self, response, username, totp_secret, totp_devicename):
        """Complete two-factor authentication (TOTP) if the site requests it."""
        soup = BeautifulSoup(response.text, "html.parser")
        if soup.find("h1", string=re.compile("Zwei\\-Faktor\\-Authentifizierung")) is None:
            print("INFO: 2FA is not used.")
            return response
        if (not totp_secret) or (not totp_devicename):
            print("ERROR: 2FA parameter is not completely set.")
            return response

        param = {"identifier": username}

        totp_input = soup.find("input", attrs={"type": "hidden", "name": "totp_token"})
        if totp_input is not None:
            param["totp_token"] = totp_input["value"]
        else:
            print("ERROR: Parsing error on 2FA site by totp_token.")
            return response

        param["action_customer_login.x"] = 1

        for device in soup.select(f"option[value*='{username}']"):
            if totp_devicename.strip() == device.text.strip():
                param["pw_id"] = device.attrs["value"]
                break

        if param.get("pw_id") is None:
            print("ERROR: Parsing error on 2FA site by device name.")
            return response

        param["totp"] = pyotp.TOTP(totp_secret).now()
        # NOTE: the generated TOTP code is intentionally NOT logged.

        return self.http_session.post(self.api_url, param)

    def login(self, username, password, totp_secret=None, totp_devicename=None):
        """Login to the Strato website and request a session ID."""
        self.http_session.get(self.api_url)
        data = {
            "identifier": username,
            "passwd": password,
            "action_customer_login.x": "Login",
        }

        time.sleep(2)
        request = self.http_session.post(self.api_url, data=data)

        request = self.login_2fa(request, username, totp_secret, totp_devicename)

        parsed_url = urllib.parse.urlparse(request.url)
        query_parameters = urllib.parse.parse_qs(parsed_url.query)
        if "sessionID" not in query_parameters:
            return False
        self.session_id = query_parameters["sessionID"][0]
        # NOTE: the Strato session id is a bearer credential and is NOT logged.
        return True

    def get_package_id(self):
        """Request the package ID for the selected domain."""
        request = self.http_session.get(
            self.api_url,
            params={
                "sessionID": self.session_id,
                "cID": 0,
                "node": "kds_CustomerEntryPage",
            },
        )
        soup = BeautifulSoup(request.text, "html.parser")
        package_anchor = soup.select_one(
            "#package_list > tbody >"
            f' tr:has(.package-information:-soup-contains("{self.second_level_domain_name}"))'
            " .jss_with_own_packagename a"
        )
        if package_anchor and package_anchor.has_attr("href"):
            link_target = urllib.parse.urlparse(package_anchor["href"])
            self.package_id = urllib.parse.parse_qs(link_target.query)["cID"][0]
            print(f"INFO: strato package id (cID): {self.package_id}")
            return

        print(
            f"ERROR: Domain {self.second_level_domain_name} not "
            "found in strato packages. Using fallback cID=1"
        )
        self.package_id = 1

    def extract_subdomain(self):
        if self.domain_name == self.second_level_domain_name:
            return ""
        if self.domain_name.endswith(self.second_level_domain_name):
            return self.domain_name[: -len("." + self.second_level_domain_name)]
        raise ValueError(
            f"Domain name {self.domain_name} does not end with "
            f"{self.second_level_domain_name}"
        )

    def get_txt_records(self):
        """Request all TXT and CNAME records related to the domain."""
        request = self.http_session.get(
            self.api_url,
            params={
                "sessionID": self.session_id,
                "cID": self.package_id,
                "node": "ManageDomains",
                "action_show_txt_records": "",
                "vhost": self.second_level_domain_name,
            },
        )

        soup = BeautifulSoup(request.text, "html.parser")

        for record_element in soup.select("div.txt-record-tmpl"):
            prefix_element = record_element.select_one("input[name='prefix']")
            if prefix_element is None:
                raise AttributeError('Element for record attribute "prefix" not found')
            prefix = prefix_element.attrs["value"]

            try:
                type_element = record_element.select_one(
                    "select[name='type'] option[selected]"
                )
                record_type = type_element.text
            except AttributeError:
                try:
                    type_select = record_element.select_one("select[name='type']")
                    record_type = type_select.get(
                        "value", type_select.find("option").get("value")
                    )
                except AttributeError:
                    raise AttributeError('Element for record attribute "type" not found')

            if record_type not in ["TXT", "CNAME"]:
                raise TypeError(
                    f'Attribute "type" with value "{record_type}" must be one of: TXT, CNAME'
                )

            value_element = record_element.select_one("textarea[name='value']")
            if value_element is None:
                raise AttributeError('Element for record attribute "value" not found')
            value = value_element.text

            self.add_txt_record(prefix, record_type, value)

        print("INFO: Current cname/txt records:")
        for item in self.records:
            print(f'INFO: - {item["prefix"]} {item["type"]}: {item["value"]}')

    def add_txt_record(self, prefix, record_type, value):
        self.records.append({"prefix": prefix, "type": record_type, "value": value})

    def remove_txt_record(self, prefix, record_type):
        for i in reversed(range(len(self.records))):
            if (
                self.records[i]["prefix"] == prefix
                and self.records[i]["type"] == record_type
            ):
                self.records.pop(i)

    def set_amce_record(self):
        self.add_txt_record(self.txt_key, "TXT", self.txt_value)

    def reset_amce_record(self):
        self.remove_txt_record(self.txt_key, "TXT")

    def push_txt_records(self):
        """Push modified TXT records back to Strato."""
        print("INFO: New cname/txt records:")
        for item in self.records:
            print(f'INFO: - {item["prefix"]} {item["type"]}: {item["value"]}')

        self.http_session.post(
            self.api_url,
            {
                "sessionID": self.session_id,
                "cID": self.package_id,
                "node": "ManageDomains",
                "vhost": self.second_level_domain_name,
                "spf_type": "NONE",
                "prefix": [r["prefix"] for r in self.records],
                "type": [r["type"] for r in self.records],
                "value": [r["value"] for r in self.records],
                "action_change_txt_records": "Einstellung+übernehmen",
            },
        )
