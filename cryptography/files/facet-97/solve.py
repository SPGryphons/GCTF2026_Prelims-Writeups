#!/usr/bin/env python3
"""Reference cube attack for Facet 97."""

from __future__ import annotations

import argparse
import json
import random
import socket
import time
from pathlib import Path


KEY_BITS = 96
LANES = 4
AFFINE_TESTS = 24


class Oracle:
    def __init__(self, host: str, port: int):
        self.connection = socket.create_connection((host, port))
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.stream = self.connection.makefile("rwb")
        self.banner = self.receive()
        self.training_cost = 0
        self.target_cost = 0

    def receive(self) -> dict:
        line = self.stream.readline()
        if not line:
            raise ConnectionError("service closed the connection")
        return json.loads(line)

    def request(self, value: dict) -> dict:
        self.stream.write(json.dumps(value, separators=(",", ":")).encode() + b"\n")
        self.stream.flush()
        response = self.receive()
        if not response.get("ok"):
            raise RuntimeError(response)
        return response

    def train(self, facet: str, key: int) -> int:
        response = self.request({"op": "train", "facet": facet, "key": f"{key:024x}"})
        self.training_cost += response["cost"]
        return int(response["sums"], 16)

    def target(self, facet: str) -> int:
        response = self.request({"op": "target", "facet": facet})
        self.target_cost += response["cost"]
        return int(response["sums"], 16)

    def redeem(self, key: int) -> dict:
        return self.request({"op": "redeem", "key": f"{key:024x}"})

    def close(self) -> None:
        self.stream.close()
        self.connection.close()


def lane(value: int, number: int) -> int:
    return (value >> number) & 1


def insert_equation(basis: dict[int, tuple[int, int]], mask: int, rhs: int) -> bool:
    while mask:
        pivot = mask.bit_length() - 1
        if pivot not in basis:
            basis[pivot] = (mask, rhs)
            return True
        prior_mask, prior_rhs = basis[pivot]
        mask ^= prior_mask
        rhs ^= prior_rhs
    if rhs:
        raise RuntimeError("inconsistent affine equations")
    return False


def solve_basis(basis: dict[int, tuple[int, int]], bits: int) -> int:
    if len(basis) != bits:
        raise RuntimeError(f"matrix rank is only {len(basis)}, expected {bits}")
    solution = 0
    for pivot in range(bits):
        mask, rhs = basis[pivot]
        lower = mask & ((1 << pivot) - 1)
        rhs ^= (lower & solution).bit_count() & 1
        if rhs:
            solution |= 1 << pivot
    return solution


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("host", nargs="?", default="127.0.0.1")
    parser.add_argument("port", nargs="?", type=int, default=8000)
    parser.add_argument(
        "--catalogue",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "dist" / "facets.json",
    )
    args = parser.parse_args()

    catalogue = json.loads(args.catalogue.read_text())
    rng = random.Random(0xFACE97)
    pairs = [(rng.getrandbits(KEY_BITS), rng.getrandbits(KEY_BITS)) for _ in range(AFFINE_TESTS)]
    oracle = Oracle(args.host, args.port)
    started = time.monotonic()
    low_basis: dict[int, tuple[int, int]] = {}
    affine_pairs = 0

    try:
        for index, facet in enumerate(catalogue["facets"], 1):
            identifier = facet["id"]
            zero = oracle.train(identifier, 0)
            possible = [True] * LANES

            for first, second in pairs:
                first_value = oracle.train(identifier, first)
                second_value = oracle.train(identifier, second)
                combined_value = oracle.train(identifier, first ^ second)
                for output_lane in range(LANES):
                    if possible[output_lane] and (
                        lane(first_value, output_lane)
                        ^ lane(second_value, output_lane)
                        ^ lane(combined_value, output_lane)
                        ^ lane(zero, output_lane)
                    ):
                        possible[output_lane] = False
                if not any(possible):
                    break

            accepted = [number for number, value in enumerate(possible) if value]
            if not accepted:
                continue

            masks = {output_lane: 0 for output_lane in accepted}
            for bit_number in range(KEY_BITS):
                value = oracle.train(identifier, 1 << bit_number)
                for output_lane in accepted:
                    if lane(value, output_lane) ^ lane(zero, output_lane):
                        masks[output_lane] |= 1 << bit_number

            target = oracle.target(identifier)
            for output_lane in accepted:
                mask = masks[output_lane]
                if not mask:
                    continue
                rhs = lane(target, output_lane) ^ lane(zero, output_lane)
                affine_pairs += 1
                if mask >> 64:
                    raise RuntimeError("global affine row unexpectedly touches the high bank")
                insert_equation(low_basis, mask, rhs)

            if index % 20 == 0 or len(low_basis) == 64:
                print(
                    f"[+] scanned={index:3d}/160 affine={affine_pairs:3d} "
                    f"low-rank={len(low_basis):2d} training={oracle.training_cost}"
                )
        low_key = solve_basis(low_basis, 64)
        print(f"[+] recovered low bank: {low_key:016x}")

        # Conditional phase: hold the recovered low bank fixed and perform the
        # affine tests only over the 32-dimensional high-key subspace.
        high_basis: dict[int, tuple[int, int]] = {}
        conditional_pairs = 0
        high_pairs = [
            (rng.getrandbits(32) << 64, rng.getrandbits(32) << 64)
            for _ in range(AFFINE_TESTS)
        ]
        for index, facet in enumerate(catalogue["facets"], 1):
            identifier = facet["id"]
            base_value = oracle.train(identifier, low_key)
            possible = [True] * LANES
            for first, second in high_pairs:
                first_value = oracle.train(identifier, low_key ^ first)
                second_value = oracle.train(identifier, low_key ^ second)
                combined_value = oracle.train(identifier, low_key ^ first ^ second)
                for output_lane in range(LANES):
                    if possible[output_lane] and (
                        lane(first_value, output_lane)
                        ^ lane(second_value, output_lane)
                        ^ lane(combined_value, output_lane)
                        ^ lane(base_value, output_lane)
                    ):
                        possible[output_lane] = False
                if not any(possible):
                    break

            accepted = [number for number, value in enumerate(possible) if value]
            if not accepted:
                continue
            masks = {output_lane: 0 for output_lane in accepted}
            for high_bit in range(32):
                value = oracle.train(identifier, low_key ^ (1 << (64 + high_bit)))
                for output_lane in accepted:
                    if lane(value, output_lane) ^ lane(base_value, output_lane):
                        masks[output_lane] |= 1 << high_bit

            target = oracle.target(identifier)
            for output_lane in accepted:
                mask = masks[output_lane]
                if not mask:
                    continue
                rhs = lane(target, output_lane) ^ lane(base_value, output_lane)
                conditional_pairs += 1
                insert_equation(high_basis, mask, rhs)

            if index % 20 == 0 or len(high_basis) == 32:
                print(
                    f"[+] conditional-scan={index:3d}/160 pairs={conditional_pairs:3d} "
                    f"high-rank={len(high_basis):2d} training={oracle.training_cost}"
                )
            if len(high_basis) == 32:
                break

        high_key = solve_basis(high_basis, 32)
        key = low_key | (high_key << 64)
        response = oracle.redeem(key)
        print(f"[+] recovered production key: {key:024x}")
        print(f"[+] flag: {response['flag']}")
        print(f"[+] training evaluations: {oracle.training_cost}")
        print(f"[+] target evaluations: {oracle.target_cost}")
        print(f"[+] elapsed: {time.monotonic() - started:.2f}s")
    finally:
        oracle.close()


if __name__ == "__main__":
    main()
