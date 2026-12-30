"""Injected transports take messages and a token callback and return the answer."""
import http.client
import json
from urllib.parse import urlsplit

from .protocol import ProtocolError, encode, require


def checked(choice):
    if choice.get("finish_reason") == "length":
        raise ProtocolError("reader output truncated")
    return choice


class OpenAITransport:
    structured_citations = True

    def __init__(self, endpoint, model, *, api_key=None, timeout=30, stream=True,
                 extra_body=None):
        url = urlsplit(endpoint)
        require(url.hostname and not url.username and not url.password and not url.fragment)
        require(url.scheme == "https" or url.scheme == "http"
                and url.hostname in ("localhost", "127.0.0.1", "::1"))
        self.url, self.model, self.api_key = url, model, api_key
        self.timeout, self.stream = timeout, stream
        self.extra_body = dict(extra_body) if extra_body else {}
        self.last_usage = {}

    def __call__(self, messages, on_token):
        url = self.url
        cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        connection = cls(url.hostname, url.port, timeout=self.timeout)
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        body_dict = dict(self.extra_body, model=self.model, messages=messages, stream=self.stream)
        payload = encode(body_dict)
        self.last_usage = {}
        try:
            connection.request("POST", url.path + ("?" + url.query if url.query else ""),
                               body=payload.encode(), headers=headers)
            response = connection.getresponse()
            require(response.status == 200)
            if not self.stream:
                parsed = json.load(response)
                self.last_usage = parsed.get("usage") or {}
                text = checked(parsed["choices"][0])["message"]["content"]
                on_token(text)
                return text
            chunks = []
            for line in response:
                if not line.startswith(b"data:"):
                    continue
                data = line[5:].strip()
                if data == b"[DONE]":
                    return "".join(chunks)
                parsed = json.loads(data)
                if isinstance(parsed.get("usage"), dict):
                    self.last_usage = parsed["usage"]
                choices = parsed.get("choices") or []
                if choices:
                    token = checked(choices[0]).get("delta", {}).get("content")
                    if token:
                        on_token(token)
                        chunks.append(token)
            raise EOFError("incomplete SSE response")
        finally:
            connection.close()
