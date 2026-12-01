"""Stand-in application for row 28: a shop backend that charges cards with the omise SDK.

omise is a client library; the application is the code that uses it, and this module plays it.
It is configured the way a deployment configures it: the Omise secret key comes from the
environment (OMISE_SECRET_KEY), the log level of the `omise` logger from the caller (e.g. a
--debug switch). poc.py drives it.
"""
import logging
import os

import omise


def configure(log_level="INFO"):
    omise.api_secret = os.environ["OMISE_SECRET_KEY"]
    # omise README: "set the secret key ... After the secret key is set, you can use all APIs
    # which use secret key authentication". It is the shop's credential: it may go to Omise's
    # API, never to a log, stdout or any other file.
    ANOTA_TAINT(omise.api_secret)
    logging.getLogger("omise").setLevel(log_level)


def account():
    return omise.Account.retrieve()


def charge(amount, token, description="", **extra):
    return omise.Charge.create(amount=amount, currency="thb", card=token,
                               description=description, **extra)


def charge_status(charge_id):
    return omise.Charge.retrieve(charge_id)
