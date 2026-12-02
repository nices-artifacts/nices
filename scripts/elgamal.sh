#!/bin/sh
# The update relation with ElGamal on Baby Jubjub in place of the Poseidon cipher, for comparison: constraints and proving time per tier (three runs of ten proofs each), and the gas of verifying its proofs and those of the NICES update relation.
# Usage: elgamal.sh [threads] [core].  With one thread (the default) the prover is pinned to the given core (default 0).
# Output: results/elgamal-<threads>.csv (every run), results/elgamal-<threads>-median.csv, and results/elgamal-gas.csv (relation, tier, public inputs, verification gas).
set -eu
. "$(dirname "$0")/env.sh"
threads=${1:-1}
core=${2:-0}
cd "$nices" && cargo build --release --bin elgamal
eg=$nices/target/release/elgamal
out=$results/elgamal-$threads.csv
echo "relation,tier,public_inputs,constraints,setup_s,mean_proving_s,mean_verification_ms,proving_key_bytes,peak_memory_mib" > "$out"
for run in 1 2 3; do
    for n in 8 16 32 64; do
        echo "run $run: update-elgamal N=$n" >&2
        if [ "$threads" = 1 ]; then RAYON_NUM_THREADS=1 taskset -c "$core" "$eg" $n 10 >> "$out"; else RAYON_NUM_THREADS=$threads "$eg" $n 10 >> "$out"; fi
    done
done
python3 "$root/scripts/median.py" "$out" | tee "$results/elgamal-$threads-median.csv"
# Gas: a Foundry project with the verifiers of both relations and a test that calls each with a real proof.
gas=$results/elgamal-gas
rm -rf "$gas" && "$eg" export "$gas"
cat > "$gas/foundry.toml" <<EOF
[profile.default]
src = "src"
out = "out"
libs = ["$nices/contracts/lib"]
remappings = ["forge-std/=$nices/contracts/lib/forge-std/src/"]
solc_version = "0.8.28"
optimizer = true
optimizer_runs = 200
evm_version = "cancun"
disable_code_size_limit = true
gas_limit = 1000000000
EOF
cd "$gas" && forge test -vv > "$gas/test.txt" 2>&1
echo "relation,tier,public_inputs,verification_gas" > "$results/elgamal-gas.csv"
sed -n 's/^ *\(ElGamal\|Nices\)\([0-9]*\) inputs \([0-9]*\) verify gas: \([0-9]*\)$/\1,\2,\3,\4/p' "$gas/test.txt" | sort -t, -k1,1 -k2,2n | tee -a "$results/elgamal-gas.csv"
forge build --sizes 2>/dev/null | grep Verifier | tee "$results/elgamal-sizes.txt"
