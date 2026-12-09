"""Read advertised development URLs through one selected HTTP loopback listener."""

import ipaddress

import httpx


class LocalDocuments:
    """Preserve Host without local DNS/TLS setup; never forward credentials or redirects."""

    def __init__(self, registry_url: str, client: httpx.Client) -> None:
        self.base = httpx.URL(registry_url)
        if (
            self.base.scheme != "http"
            or not ipaddress.ip_address(self.base.host).is_loopback
            or self.base.path != "/"
            or self.base.userinfo
            or self.base.query
            or self.base.fragment
        ):
            raise ValueError("use an HTTP loopback IP URL, e.g. http://127.0.0.1:8080")
        self.client = client

    def fetch_bounded(self, url: str, maximum: int) -> bytes:
        advertised = httpx.URL(url)
        if advertised.scheme != "https" or not advertised.host or advertised.userinfo:
            raise ValueError("public documents require an HTTPS URL without userinfo")
        local = advertised.copy_with(
            scheme="http", host=self.base.host, port=self.base.port, fragment=None,
        )
        request = self.client.build_request("GET", local, headers={
            "Host": advertised.netloc.decode(),
        })
        request.headers.pop("Authorization", None)
        request.headers.pop("Cookie", None)
        response = self.client.send(request, stream=True, follow_redirects=False)
        try:
            if response.status_code != 200:
                raise httpx.HTTPStatusError(
                    f"reading {url}: HTTP {response.status_code}", request=request, response=response,
                )
            data = bytearray()
            for chunk in response.iter_bytes(chunk_size=65536):
                if len(data) + len(chunk) > maximum:
                    raise ValueError(f"document at {url} exceeds {maximum} bytes")
                data.extend(chunk)
            return bytes(data)
        finally:
            response.close()
