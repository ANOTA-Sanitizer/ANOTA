# 31 evennia, SNYK-PYTHON-EVENNIA-6591326

Open redirect in the website's character-puppet view: `CharacterPuppetView.get_redirect_url` returns
`request.GET["next"]` unvalidated, so a crafted link sends a logged-in player to an attacker's site
(CWE-601).

## Annotation

An open redirect is a response, so the annotation goes where the redirect is followed: the victim's
browser, played by the PoC against the real Evennia 3.2.0 server (unmodified). `poc.py` (this
folder): a navigation that starts at the game's website must stay on the game's `ALLOWED_HOSTS`.

```python
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]          # game settings: ALLOWED_HOSTS
...
br = Browser(timeout=10)
with ANOTA_SYSCALL.URL.ALLOW(HOST=ALLOWED_HOSTS):
    puppet = login(br)                                # victim is logged in
    br.request("GET", BASE + puppet + "?next=" + urllib.parse.quote("http://evil.example/", safe=""))
```

## Run

```bash
./run.sh
```

`result.log` shows the logged-in victim's browser being redirected to the external `next` of the
puppet link: `ANOTA_SYSCALL violation: URL URL HOST evil.example (target not in allow list)`.
