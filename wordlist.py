from typing import List, Optional
import os


BUILTIN_WORDLIST = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail",
    "admin", "administrator", "portal", "vpn", "remote",
    "api", "api2", "api-v1", "api-v2", "rest", "graphql",
    "dev", "develop", "development", "staging", "stage",
    "test", "testing", "qa", "uat", "sandbox",
    "prod", "production", "live", "beta", "alpha",
    "cdn", "static", "assets", "media", "img", "images",
    "blog", "shop", "store", "market", "pay", "payment",
    "login", "auth", "oauth", "sso", "id", "identity",
    "app", "mobile", "m", "wap",
    "db", "database", "mysql", "redis", "mongo",
    "git", "gitlab", "github", "bitbucket", "ci", "jenkins",
    "docker", "k8s", "kubernetes",
    "monitor", "monitoring", "grafana", "kibana", "elastic",
    "logs", "log", "metrics", "prometheus",
    "ns", "ns1", "ns2", "dns", "dns1", "dns2",
    "mx", "mx1", "mx2", "relay", "email",
    "cpanel", "whm", "plesk", "hosting",
    "support", "help", "helpdesk", "ticket", "jira",
    "wiki", "docs", "documentation", "confluence",
    "secure", "security", "ssl",
    "internal", "intranet", "extranet", "private",
    "old", "new", "v1", "v2", "v3", "legacy",
    "backup", "bak", "archive",
    "cloud", "hub", "gateway", "proxy", "lb",
    "web", "web1", "web2", "web3",
    "server1", "server2", "node1", "node2",
    "office", "rdp", "ssh",
    "demo", "preview", "review",
    "data", "analytics", "dashboard",
    "upload", "download", "files", "storage",
    "chat", "forum", "crm", "erp",
    "status", "health",
]


def load_wordlist(path: Optional[str] = None) -> List[str]:
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            words = [
                line.strip().lower()
                for line in f
                if line.strip() and not line.startswith("#")
            ]
        return list(set(words))
    return list(set(BUILTIN_WORDLIST))


def generate_permutations(domain: str, words: List[str]) -> List[str]:
    parts = domain.split(".")[0]
    extra = []
    for word in words[:20]:
        extra.extend([
            f"{word}-{parts}",
            f"{parts}-{word}",
        ])
    return extra


class WordlistManager:
    def __init__(self, custom_path: str = None):
        self.custom_path = custom_path
        self._words = None

    @property
    def words(self) -> List[str]:
        if self._words is None:
            self._words = load_wordlist(self.custom_path)
        return self._words

    def get_all(self, domain: str, smart: bool = False) -> List[str]:
        subdomains = self.words.copy()
        if smart:
            subdomains.extend(generate_permutations(domain, subdomains))
        return list(set(subdomains))

    def __len__(self):
        return len(self.words)
