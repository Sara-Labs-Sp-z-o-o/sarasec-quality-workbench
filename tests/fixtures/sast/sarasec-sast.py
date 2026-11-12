# Synthetic fixtures for semgrep --test. Annotations precede the line they describe.
import logging
import os
import subprocess

import jwt
import requests

logger = logging.getLogger(__name__)


def positives(user, cur, token, name):
    # ruleid: sarasec-python-subprocess-shell
    subprocess.run("ls " + user, shell=True)
    # ruleid: sarasec-python-os-system-dynamic
    os.system("ls " + user)
    # ruleid: sarasec-python-eval-dynamic
    eval(user)
    # ruleid: sarasec-python-eval-dynamic
    exec(user)
    # ruleid: sarasec-python-sql-string-building
    cur.execute(f"select * from t where n = '{name}'")
    # ruleid: sarasec-python-sql-string-building
    cur.execute("select * from t where n = '" + name + "'")
    # ruleid: sarasec-python-sql-string-building
    cur.execute("select * from t where n = '{}'".format(name))
    # ruleid: sarasec-python-sql-string-building
    cur.execute("select * from t where n = '%s'" % name)
    # ruleid: sarasec-python-jwt-no-verify
    jwt.decode(token, options={"verify_signature": False})
    # ruleid: sarasec-python-tls-verify-disabled
    requests.get("https://example.org", verify=False)
    # ruleid: sarasec-python-secret-logging
    logger.info("login", token)
    # ruleid: sarasec-python-secret-logging
    logging.warning("%s", api_key)


def negatives(user, cur, token, name):
    # ok: sarasec-python-subprocess-shell
    subprocess.run(["ls", user])
    # ok: sarasec-python-subprocess-shell
    subprocess.run("ls -l", shell=True)
    # ok: sarasec-python-os-system-dynamic
    os.system("true")
    # ok: sarasec-python-eval-dynamic
    eval("1 + 1")
    # ok: sarasec-python-sql-string-building
    cur.execute("select * from t where n = %s", (name,))
    # ok: sarasec-python-sql-string-building
    cur.execute("select 1")
    # ok: sarasec-python-jwt-no-verify
    jwt.decode(token, "key", algorithms=["HS256"])
    # ok: sarasec-python-tls-verify-disabled
    requests.get("https://example.org", verify=True)
    # ok: sarasec-python-secret-logging
    logger.info("login for %s", name)
    # ok: sarasec-python-secret-logging
    logger.info("token count", len(token))
