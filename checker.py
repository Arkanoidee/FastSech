import asyncio
import socket
import ssl
import re
from dataclasses import dataclass, field
from typing import List, Optional, Dict
from datetime import datetime

import aiohttp
import aiodns


@dataclass
class SubdomainResult:
    subdomain: str
    domain: str
    full_domain: str

    ip_addresses: List[str] = field(default_factory=list)
    cname: Optional[str] = None
    mx_records: List[str] = field(default_factory=list)

    http_status: Optional[int] = None
    https_status: Optional[int] = None
    http_title: Optional[str] = None
    server_header: Optional[str] = None
    redirect_url: Optional[str] = None

    ssl_valid: bool = False
    ssl_expiry: Optional[str] = None
    ssl_issuer: Optional[str] = None

    is_alive: bool = False
    ports_open: List[int] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)

    risk_level: str = "unknown"
    risk_reasons: List[str] = field(default_factory=list)

    discovered_at: str = field(
        default_factory=lambda: datetime.now().isoformat()
    )

    def to_dict(self) -> Dict:
        return {
            "subdomain": self.subdomain,
            "full_domain": self.full_domain,
            "ip_addresses": self.ip_addresses,
            "cname": self.cname,
            "http_status": self.http_status,
            "https_status": self.https_status,
            "http_title": self.http_title,
            "server_header": self.server_header,
            "ssl_valid": self.ssl_valid,
            "ssl_expiry": self.ssl_expiry,
            "is_alive": self.is_alive,
            "ports_open": self.ports_open,
            "technologies": self.technologies,
            "risk_level": self.risk_level,
            "risk_reasons": self.risk_reasons,
            "discovered_at": self.discovered_at,
        }


class SubdomainChecker:
    def __init__(self, config):
        self.config = config
        self._resolver = None

    def _get_resolver(self) -> aiodns.DNSResolver:
        if self._resolver is None:
            self._resolver = aiodns.DNSResolver(
                nameservers=self.config.DNS_SERVERS,
                timeout=self.config.TIMEOUT,
            )
        return self._resolver

    async def resolve_dns(self, hostname: str) -> SubdomainResult:
        parts = hostname.split(".")
        result = SubdomainResult(
            subdomain=parts[0],
            domain=".".join(parts[1:]),
            full_domain=hostname,
        )

        resolver = self._get_resolver()

        try:
            answers = await resolver.query(hostname, "A")
            result.ip_addresses = [r.host for r in answers]
            result.is_alive = True
        except Exception:
            pass

        if not result.ip_addresses:
            try:
                answers = await resolver.query(hostname, "CNAME")
                result.cname = str(answers.cname)
                result.is_alive = True
                try:
                    a_answers = await resolver.query(result.cname, "A")
                    result.ip_addresses = [r.host for r in a_answers]
                except Exception:
                    pass
            except Exception:
                pass

        try:
            mx_answers = await resolver.query(hostname, "MX")
            result.mx_records = [str(r.host) for r in mx_answers]
        except Exception:
            pass

        return result

    async def check_http(
        self,
        result: SubdomainResult,
        session: aiohttp.ClientSession,
    ) -> SubdomainResult:
        for scheme in ["https", "http"]:
            url = f"{scheme}://{result.full_domain}"
            try:
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=self.config.TIMEOUT),
                    allow_redirects=True,
                    ssl=False,
                ) as resp:
                    server = resp.headers.get("Server", "")
                    powered_by = resp.headers.get("X-Powered-By", "")

                    try:
                        body = await asyncio.wait_for(resp.text(), timeout=2.0)
                        title = self._extract_title(body)
                        techs = self._detect_technologies(body, resp.headers)
                    except Exception:
                        title = None
                        techs = []

                    if scheme == "https":
                        result.https_status = resp.status
                    else:
                        result.http_status = resp.status

                    if not result.http_title:
                        result.http_title = title
                    if not result.server_header:
                        result.server_header = server or powered_by

                    result.technologies.extend(techs)

                    if str(resp.url) != url:
                        result.redirect_url = str(resp.url)

            except Exception:
                pass

        result.technologies = list(set(result.technologies))
        return result

    async def check_ssl(self, result: SubdomainResult) -> SubdomainResult:
        try:
            context = ssl.create_default_context()
            loop = asyncio.get_event_loop()
            conn = await asyncio.wait_for(
                loop.run_in_executor(
                    None,
                    lambda: self._get_ssl_info(result.full_domain, context),
                ),
                timeout=5.0,
            )
            if conn:
                result.ssl_valid = conn.get("valid", False)
                result.ssl_expiry = conn.get("expiry")
                result.ssl_issuer = conn.get("issuer")
        except Exception:
            pass
        return result

    def _get_ssl_info(self, hostname: str, context: ssl.SSLContext) -> Dict:
        try:
            with socket.create_connection((hostname, 443), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    not_after = cert.get("notAfter", "")
                    issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                    issuer = issuer_dict.get(
                        "organizationName",
                        issuer_dict.get("commonName", "Unknown"),
                    )
                    return {"valid": True, "expiry": not_after, "issuer": issuer}
        except ssl.SSLCertVerificationError:
            return {"valid": False}
        except Exception:
            return {}

    def _extract_title(self, html: str) -> Optional[str]:
        match = re.search(
            r"<title[^>]*>(.*?)</title>",
            html,
            re.IGNORECASE | re.DOTALL,
        )
        if match:
            title = match.group(1).strip()
            return title[:100] if title else None
        return None

    def _detect_technologies(self, html: str, headers) -> List[str]:
        techs = []
        content = html.lower()
        server = headers.get("Server", "").lower()
        powered = headers.get("X-Powered-By", "").lower()

        checks = [
            ("nginx", server, "Nginx"),
            ("apache", server, "Apache"),
            ("iis", server, "IIS"),
            ("cloudflare", server, "Cloudflare"),
            ("php", powered, "PHP"),
            ("asp.net", powered, "ASP.NET"),
            ("python", powered, "Python"),
            ("express", powered, "Express.js"),
        ]
        for needle, haystack, name in checks:
            if needle in haystack:
                techs.append(name)

        content_checks = [
            ("wp-content", "WordPress"),
            ("joomla", "Joomla"),
            ("drupal", "Drupal"),
            ("__react", "React"),
            ("__vue", "Vue.js"),
            ("angular", "Angular"),
        ]
        for needle, name in content_checks:
            if needle in content:
                techs.append(name)

        return techs

    def assess_risk(self, result: SubdomainResult) -> SubdomainResult:
        risks = []
        level = "low"

        high_risk_words = [
            "admin", "administrator", "cpanel",
            "phpmyadmin", "jenkins", "gitlab",
        ]
        if any(w in result.subdomain.lower() for w in high_risk_words):
            risks.append("Administrative interface detected")
            level = "high"

        dev_words = ["dev", "test", "staging", "qa", "beta", "sandbox"]
        if any(w in result.subdomain.lower() for w in dev_words):
            risks.append("Development environment exposed")
            if level == "low":
                level = "medium"

        if result.is_alive and not result.ssl_valid:
            risks.append("No valid SSL certificate")
            if level == "low":
                level = "medium"

        db_words = ["db", "database", "mysql", "mongo", "redis", "elastic"]
        if any(w in result.subdomain.lower() for w in db_words):
            risks.append("Database service possibly exposed")
            level = "critical"

        critical_ports = [22, 3306, 5432, 27017, 6379]
        open_critical = [p for p in result.ports_open if p in critical_ports]
        if open_critical:
            risks.append(f"Critical ports open: {open_critical}")
            level = "critical"

        if result.cname and not result.ip_addresses:
            risks.append("Possible subdomain takeover candidate")
            level = "critical"

        result.risk_level = level
        result.risk_reasons = risks
        return result

    async def check_ports(self, result: SubdomainResult) -> SubdomainResult:
        if not result.ip_addresses:
            return result

        ip = result.ip_addresses[0]
        open_ports = []

        async def check_port(port: int):
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=1.5,
                )
                writer.close()
                await writer.wait_closed()
                open_ports.append(port)
            except Exception:
                pass

        await asyncio.gather(
            *[check_port(p) for p in self.config.COMMON_PORTS],
            return_exceptions=True,
        )

        result.ports_open = sorted(open_ports)
        return result

    async def full_check(
        self,
        subdomain: str,
        domain: str,
        session: aiohttp.ClientSession,
        check_ports: bool = False,
    ) -> Optional[SubdomainResult]:
        hostname = f"{subdomain}.{domain}"
        result = await self.resolve_dns(hostname)

        if not result.is_alive:
            return None

        result = await self.check_http(result, session)

        if result.ip_addresses:
            result = await self.check_ssl(result)

        if check_ports:
            result = await self.check_ports(result)

        result = self.assess_risk(result)
        return result
