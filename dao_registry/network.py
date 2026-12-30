"""Networks where the registry may run. Mainnet is refused until the contract is audited."""

from dataclasses import dataclass

_MAINNET_GENESIS = "1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003"
_MAINNET_LBTC = "6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d"


@dataclass(frozen=True)
class Network:
    name: str
    hrp: str  # prefix of unblinded addresses
    lbtc: str
    genesis: str

    def __post_init__(self) -> None:
        if self.hrp == "ex" or self.genesis == _MAINNET_GENESIS or self.lbtc == _MAINNET_LBTC:
            raise ValueError("a mainnet da Liquid está bloqueada até a auditoria do contrato")


TESTNET = Network(
    name="liquidtestnet",
    hrp="tex",
    lbtc="144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49",
    genesis="a771da8e52ee6ad581ed1e9a99825e5b3b7992225534eaa2ae23244fe26ab1c1",
)
