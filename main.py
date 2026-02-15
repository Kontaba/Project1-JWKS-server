import time
import threading
import pytest
import requests
import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import rsa

import main

TEST_PORT = 18080
BASE_URL = f"http://localhost:{TEST_PORT}"

@pytest.fixture(autouse=True)
def reset_keys():
    main.keys.clear()
    yield
    main.keys.clear()
    
@pytest.fixture()
def server(reset_keys):
    main.init_keys()
    from http.server import HTTPServer
    httpd = HTTPServer(("", TEST_PORT), main.JWKSRequestHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield httpd
    httpd.shutdown()
    
class TestKeyGeneration:
    def test_generate_valid_key(self):
        entry = main.generate_key_pair(expired=False)
        assert entry["expiry"] > int(time.time())
        assert entry["kid"] is not None
        assert entry["private_key"] is not None

    def test_generate_expired_key(self):
        entry = main.generate_key_pair(expired=True)
        assert entry["expiry"] < int(time.time())

    def test_key_is_rsa(self):
        entry = main.generate_key_pair()
        assert isinstance(entry["private_key"], rsa.RSAPrivateKey)

    def test_unique_kids(self):
        k1 = main.generate_key_pair()
        k2 = main.generate_key_pair()
        assert k1["kid"] != k2["kid"]

    def test_keys_stored_in_list(self):
        main.generate_key_pair()
        main.generate_key_pair()
        assert len(main.keys) == 2

class TestKeyFiltering:
    def test_get_unexpired_keys(self):
        main.generate_key_pair(expired=False)
        main.generate_key_pair(expired=True)
        valid = main.get_unexpired_keys()
        assert len(valid) == 1
        assert valid[0]["expiry"] > int(time.time())

    def test_get_expired_key(self):
        main.generate_key_pair(expired=True)
        expired = main.get_expired_key()
        assert expired is not None
        assert expired["expiry"] < int(time.time())

    def test_get_expired_key_returns_none(self):
        main.generate_key_pair(expired=False)
        assert main.get_expired_key() is None

class TestJWKFormat:
    def test_jwk_fields(self):
        entry = main.generate_key_pair()
        jwk = main.key_to_jwk(entry)
        assert jwk["alg"] == "RS256"
        assert jwk["kty"] == "RSA"
        assert jwk["use"] == "sig"
        assert jwk["kid"] == entry["kid"]
        assert "n" in jwk
        assert "e" in jwk

    def test_base64url_encoding(self):
        result = main.int_to_base64url(65537)
        assert isinstance(result, str)
        assert "=" not in result 
        assert "/" not in result

class TestInitKeys:
    def test_creates_two_keys(self):
        main.init_keys()
        assert len(main.keys) == 2

    def test_one_valid_one_expired(self):
        main.init_keys()
        now = int(time.time())
        valid = [k for k in main.keys if k["expiry"] > now]
        expired = [k for k in main.keys if k["expiry"] <= now]
        assert len(valid) == 1
        assert len(expired) == 1

class TestJWKSEndpoint:
    def test_returns_200(self, server):
        resp = requests.get(f"{BASE_URL}/.well-known/jwks.json")
        assert resp.status_code == 200

    def test_returns_valid_json(self, server):
        resp = requests.get(f"{BASE_URL}/.well-known/jwks.json")
        data = resp.json()
        assert "keys" in data
        assert isinstance(data["keys"], list)

    def test_only_serves_valid_keys(self, server):
        resp = requests.get(f"{BASE_URL}/.well-known/jwks.json")
        data = resp.json()
        for key in data["keys"]:
            assert "kid" in key
            assert "n" in key
            assert "e" in key
            assert key["kty"] == "RSA"

    def test_content_type_json(self, server):
        resp = requests.get(f"{BASE_URL}/.well-known/jwks.json")
        assert "application/json" in resp.headers["Content-Type"]

class TestAuthEndpoint:
    def test_returns_200(self, server):
        resp = requests.post(f"{BASE_URL}/auth")
        assert resp.status_code == 200

    def test_returns_valid_jwt(self, server):
        resp = requests.post(f"{BASE_URL}/auth")
        token = resp.text
        payload = pyjwt.decode(token, options={"verify_signature": False})
        assert "sub" in payload
        assert "exp" in payload
        assert payload["exp"] > int(time.time())

    def test_jwt_has_kid(self, server):
        resp = requests.post(f"{BASE_URL}/auth")
        header = pyjwt.get_unverified_header(resp.text)
        assert "kid" in header

    def test_expired_query_param(self, server):
        resp = requests.post(f"{BASE_URL}/auth?expired=true")
        payload = pyjwt.decode(resp.text, options={"verify_signature": False})
        assert payload["exp"] < int(time.time())

    def test_jwt_verifiable_against_jwks(self, server):
        token_resp = requests.post(f"{BASE_URL}/auth")
        token = token_resp.text

        jwks_resp = requests.get(f"{BASE_URL}/.well-known/jwks.json")
        jwks_data = jwks_resp.json()

        header = pyjwt.get_unverified_header(token)
        kid = header["kid"]
        matching = [k for k in jwks_data["keys"] if k["kid"] == kid]
        assert len(matching) == 1

        from jwt import PyJWK
        pub_key = PyJWK(matching[0])
        decoded = pyjwt.decode(token, pub_key.key, algorithms=["RS256"])
        assert decoded["sub"] == "userABC"

class TestMethodNotAllowed:
    def test_post_to_jwks(self, server):
        resp = requests.post(f"{BASE_URL}/.well-known/jwks.json")
        assert resp.status_code == 405

    def test_get_to_auth(self, server):
        resp = requests.get(f"{BASE_URL}/auth")
        assert resp.status_code == 405

    def test_put(self, server):
        resp = requests.put(f"{BASE_URL}/auth")
        assert resp.status_code == 405

    def test_patch(self, server):
        resp = requests.patch(f"{BASE_URL}/auth")
        assert resp.status_code == 405

    def test_delete(self, server):
        resp = requests.delete(f"{BASE_URL}/auth")
        assert resp.status_code == 405

    def test_unknown_path(self, server):
        resp = requests.get(f"{BASE_URL}/doesntexist")

        assert resp.status_code == 405