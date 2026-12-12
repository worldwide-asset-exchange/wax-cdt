"""Single-use WAX node and wallet, reachable only inside their own container."""
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from uuid import uuid4


class ChainError(RuntimeError):
    pass


class ContractAssertion(ChainError):
    pass


class Node:
    def __init__(self) -> None:
        self.expiration = 60
        self.name = f"pqtypes-{uuid4().hex}"

    def execute(self, *args: str, stdin: str | None = None, sensitive: bool = False) -> str:
        result = subprocess.run(["docker", "exec", "-i", self.name, *args], input=stdin,
                                capture_output=True, text=True, timeout=120, check=False)
        if result.returncode:
            # Key setup output can contain the private key, so only the exit code is reported.
            if sensitive:
                raise ChainError(f"{args[0]} failed during key setup (exit {result.returncode})")
            raise ChainError(result.stderr + result.stdout)
        return result.stdout.strip()

    def put(self, path: str, value: str) -> None:
        self.execute("sh", "-c", 'cat > "$1"', "sh", path, stdin=value)

    def cleos(self, *args: str) -> dict:
        data = json.loads(self.execute("cleos", "--wallet-url", "http://127.0.0.1:8900", *args))
        if not isinstance(data, dict):
            raise ChainError("Expected a JSON object from cleos")
        error = data.get("error") or (data.get("processed") or {}).get("except")
        if error:
            if error.get("name") == "eosio_assert_message_exception":
                raise ContractAssertion(error["stack"][0]["data"]["s"])
            raise ChainError(json.dumps(error))
        return data

    def start_services(self) -> None:
        pair = self.execute("cleos", "create", "key", "--to-console", sensitive=True)
        public_match = re.search(r"^Public key: (\S+)$", pair, re.MULTILINE)
        private_match = re.search(r"^Private key: (\S+)$", pair, re.MULTILINE)
        if not public_match or not private_match:
            raise ChainError("cleos create key did not return both public and private keys")
        public, private = public_match[1], private_match[1]
        config = {
            "max_block_net_usage": 1048576, "target_block_net_usage_pct": 1000,
            "max_transaction_net_usage": 524288, "base_per_transaction_net_usage": 12,
            "net_usage_leeway": 500, "context_free_discount_net_usage_num": 20,
            "context_free_discount_net_usage_den": 100, "max_block_cpu_usage": 1000000,
            "target_block_cpu_usage_pct": 1000, "max_transaction_cpu_usage": 150000,
            "min_transaction_cpu_usage": 100, "max_transaction_lifetime": 3600,
            "deferred_trx_expiration_window": 600, "max_transaction_delay": 3888000,
            "max_inline_action_size": 300000, "max_inline_action_depth": 6, "max_authority_depth": 6,
        }
        genesis = {
            "initial_timestamp": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="milliseconds"),
            "initial_key": public, "initial_configuration": config,
        }
        self.put("/tmp/genesis.json", json.dumps(genesis))
        self.execute("sh", "-c", "umask 077; cat > /tmp/config.ini",
                     stdin=f"signature-provider = {public}=KEY:{private}\n", sensitive=True)
        for program, args in [
            ("nodeos", ["-e", "-p", "eosio", "--config-dir", "/tmp", "--data-dir", "/tmp/chain",
                        "--genesis-json", "/tmp/genesis.json", "--max-transaction-time", "200",
                        "--plugin", "eosio::chain_api_plugin", "--plugin", "eosio::producer_plugin"]),
            ("keosd", ["--http-server-address", "127.0.0.1:8900", "--wallet-dir", "/tmp/wallet",
                       "--config-dir", "/tmp/keosd"]),
        ]:
            subprocess.run(["docker", "exec", "-d", self.name, "sh", "-c",
                            'exec "$@" > "/tmp/$1.log" 2>&1', "sh", program, *args], check=True)

        until = time.monotonic() + 60
        while True:
            try:
                self.cleos("get", "info")
                self.execute("cleos", "--wallet-url", "http://127.0.0.1:8900", "wallet", "list")
                break
            except ChainError:
                if time.monotonic() >= until:
                    # Only publish node diagnostics after removing the temporary key.
                    log = self.execute("tail", "-40", "/tmp/nodeos.log").replace(private, "[key]")
                    raise ChainError(f"Node or wallet did not become ready within 60 seconds.\n{log}") from None
                time.sleep(0.5)
        self.execute("cleos", "--wallet-url", "http://127.0.0.1:8900", "wallet", "create",
                     "--file", "/tmp/password", sensitive=True)
        self.execute("cleos", "--wallet-url", "http://127.0.0.1:8900", "wallet", "import",
                     stdin=private + "\n", sensitive=True)
        for account in ("previous", "candidate"):
            self.cleos("create", "account", "eosio", account, public, public, "-j")
            self.cleos("set", "code", account, f"/tmp/{account}.wasm", "-j")

    def push(self, account: str, action: str, data: bytes) -> dict:
        item = {"account": account, "name": action, "data": data.hex(),
                "authorization": [{"actor": account, "permission": "active"}]}
        self.put("/tmp/trx.json", json.dumps({"actions": [item]}))
        # Keep repeated transactions distinct within the same block.
        self.expiration += 1
        return self.cleos("push", "transaction", "/tmp/trx.json", "-x", str(self.expiration))
