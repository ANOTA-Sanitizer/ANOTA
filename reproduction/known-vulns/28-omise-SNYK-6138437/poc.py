"""SNYK-PYTHON-OMISE-6138437: with the `omise` logger at DEBUG, omise 0.11.0 logs the Authorization
header, i.e. the account's secret key. The shop (shop.py) makes one API call with its logger at
DEBUG; Omise's API answers with a canned response (requests.get replaced, as in omise's own tests)."""
import logging
import os

import requests

import shop


class Response:
    def json(self):
        return {"object": "account", "id": "acct_test", "email": None, "created": "2014-10-20T08:21:42Z"}


requests.get = lambda *args, **kwargs: Response()
os.environ["OMISE_SECRET_KEY"] = "skey_test_5x7k2q9w5x7k2q9w5x7k2q9w5x7k2q9wzz"
shop.configure(logging.DEBUG)
print("account:", shop.account().id)
