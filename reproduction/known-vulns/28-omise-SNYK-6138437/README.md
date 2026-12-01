# 28 omise-python, SNYK-PYTHON-OMISE-6138437

With the `omise` logger at DEBUG, omise 0.11.0 logs the `Authorization` header, i.e. the account's
secret key (CWE-200).

## Annotation

omise is a client library; the annotation is in the application that uses it, the row's stand-in shop
backend `shop.py` (this folder), right after the secret key is set:

```python
def configure(log_level="INFO"):
    omise.api_secret = os.environ["OMISE_SECRET_KEY"]
    # omise README: "set the secret key ... After the secret key is set, you can use all APIs
    # which use secret key authentication". It is the shop's credential: it may go to Omise's
    # API, never to a log, stdout or any other file.
    ANOTA_TAINT(omise.api_secret)
    logging.getLogger("omise").setLevel(log_level)
```

## Run

```bash
./run.sh
```

`result.log` shows the secret key logged by omise 0.11.0 at DEBUG:
`ANOTA_TAINT violation: tainted object <str object at ...> passed to sink method write of _io.TextIOWrapper objects`.
