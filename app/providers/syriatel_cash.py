from __future__ import annotations

from typing import Any

from .base import ProviderUnavailable


class SyriatelCashAdapter:
    provider = "syriatel_cash"

    @property
    def status(self) -> dict[str, Any]:
        return {"provider": self.provider, "state": "PENDING_INTEGRATION"}

    async def start_link(self, account_id: str) -> dict[str, Any]:
        raise ProviderUnavailable("Syriatel Cash integration is not configured")

    async def check_link(self, session_id: str) -> dict[str, Any]:
        raise ProviderUnavailable("Syriatel Cash integration is not configured")

    async def fetch_transactions(self, account_id: str, cursor: str | None = None) -> dict[str, Any]:
        raise ProviderUnavailable("Syriatel Cash integration is not configured")

    async def get_transaction(self, account_id: str, transaction_id: str) -> dict[str, Any]:
        raise ProviderUnavailable("Syriatel Cash integration is not configured")
