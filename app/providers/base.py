from __future__ import annotations

from typing import Any, Protocol


class ProviderUnavailable(RuntimeError):
    code = "PENDING_INTEGRATION"
    status_code = 503


class ProviderAdapter(Protocol):
    @property
    def status(self) -> dict[str, Any]: ...

    async def start_link(self, account_id: str) -> dict[str, Any]: ...

    async def check_link(self, session_id: str) -> dict[str, Any]: ...

    async def fetch_transactions(self, account_id: str, cursor: str | None = None) -> dict[str, Any]: ...

    async def get_transaction(self, account_id: str, transaction_id: str) -> dict[str, Any]: ...
