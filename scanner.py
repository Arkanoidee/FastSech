import asyncio
from typing import List, Callable, Optional

import aiohttp
from rich.progress import (
    Progress,
    SpinnerColumn,
    BarColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
    MofNCompleteColumn,
)

from fastsech.checker import SubdomainChecker, SubdomainResult
from fastsech.wordlist import WordlistManager


class FastSechScanner:
    def __init__(
        self,
        domain: str,
        config,
        wordlist_path: str = None,
        threads: int = None,
        check_ports: bool = False,
        smart_mode: bool = False,
        on_found: Callable = None,
    ):
        self.domain = domain.lstrip("*.").lower().strip()
        self.config = config
        self.threads = threads or config.THREADS
        self.check_ports = check_ports
        self.smart_mode = smart_mode
        self.on_found = on_found

        self.wordlist_manager = WordlistManager(wordlist_path)
        self.checker = SubdomainChecker(config)

        self.results: List[SubdomainResult] = []
        self.scanned = 0
        self.found = 0
        self._semaphore = None

    async def _scan_one(
        self,
        subdomain: str,
        session: aiohttp.ClientSession,
        progress=None,
        task_id=None,
    ):
        async with self._semaphore:
            try:
                result = await self.checker.full_check(
                    subdomain=subdomain,
                    domain=self.domain,
                    session=session,
                    check_ports=self.check_ports,
                )
                if result:
                    self.results.append(result)
                    self.found += 1
                    if self.on_found:
                        self.on_found(result)
            except Exception:
                pass
            finally:
                self.scanned += 1
                if progress and task_id is not None:
                    progress.advance(task_id)

    async def run(self, show_progress: bool = True) -> List[SubdomainResult]:
        subdomains = self.wordlist_manager.get_all(
            self.domain, smart=self.smart_mode
        )

        self._semaphore = asyncio.Semaphore(self.threads)

        connector = aiohttp.TCPConnector(
            limit=self.threads,
            force_close=True,
            enable_cleanup_closed=True,
        )
        headers = {"User-Agent": self.config.USER_AGENT}

        async with aiohttp.ClientSession(
            connector=connector, headers=headers
        ) as session:
            if show_progress:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[bold blue]FastSech[/bold blue]"),
                    BarColumn(),
                    MofNCompleteColumn(),
                    TextColumn("[green]{task.fields[found]}[/green] found"),
                    TimeElapsedColumn(),
                    TimeRemainingColumn(),
                ) as progress:
                    task = progress.add_task(
                        "Scanning...", total=len(subdomains), found=0
                    )

                    original_callback = self.on_found

                    def update_progress(result):
                        progress.update(task, found=self.found)
                        if original_callback:
                            original_callback(result)

                    self.on_found = update_progress

                    tasks = [
                        self._scan_one(sub, session, progress, task)
                        for sub in subdomains
                    ]
                    await asyncio.gather(*tasks, return_exceptions=True)
            else:
                tasks = [self._scan_one(sub, session) for sub in subdomains]
                await asyncio.gather(*tasks, return_exceptions=True)

        risk_order = {
            "critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4
        }
        self.results.sort(key=lambda r: risk_order.get(r.risk_level, 4))
        return self.results

    def get_stats(self) -> dict:
        return {
            "total_scanned": self.scanned,
            "total_found": self.found,
            "critical": sum(1 for r in self.results if r.risk_level == "critical"),
            "high": sum(1 for r in self.results if r.risk_level == "high"),
            "medium": sum(1 for r in self.results if r.risk_level == "medium"),
            "low": sum(1 for r in self.results if r.risk_level == "low"),
            "with_ssl": sum(1 for r in self.results if r.ssl_valid),
            "alive": len(self.results),
        }
