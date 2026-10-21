"""Zero-key SRP bypass using only public challenges and verification callbacks."""

from collections.abc import Callable

from Python.Set5.Solution5_33 import P
from Python.Set5.Solution5_36 import (
    IDENTITY,
    SrpHello,
    SrpSession,
    fixture_server,
    proof_for,
    proof_for_manual,
)


def authenticate_without_password(
    begin: Callable[[SrpHello], SrpSession], identity: str, public: int,
    *, manual: bool = False,
) -> bool:
    session = begin(SrpHello(identity, public))
    derive = proof_for_manual if manual else proof_for
    return session.verify(derive(0, session.challenge.salt))


def solve() -> tuple[bool, ...]:
    server = fixture_server()
    return tuple(
        authenticate_without_password(server.begin, IDENTITY, multiplier * P)
        for multiplier in (0, 1, 2, 5)
    )


def solve_manual() -> tuple[bool, ...]:
    server = fixture_server(manual=True)
    return tuple(
        authenticate_without_password(
            server.begin, IDENTITY, multiplier * P, manual=True
        )
        for multiplier in (0, 1, 2, 5)
    )


def challenge37() -> bool:
    result = solve()
    return result == solve_manual() and all(result)


def main() -> None:
    for multiplier, accepted in zip((0, 1, 2, 5), solve(), strict=True):
        print(f"A={multiplier}*N: password-free login {str(accepted).lower()}")


if __name__ == "__main__":
    main()
