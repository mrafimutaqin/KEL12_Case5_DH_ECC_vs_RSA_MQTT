"""
run_experiment.py
Case 5: Compare ECDH vs classic DH (RSA-family modulus sizes) over MQTT.

For each algorithm variant (3 ECC key sizes + 3 DH key sizes) and
each message size (50,100,150,200,250 bytes), run NUM_SAMPLES iterations
of a full key-exchange + encrypted message exchange between two MQTT
clients ("alice" and "bob") on a local broker.

Records:
  - comp_a1  : Alice's keypair generation time
  - comp_b1  : Bob's keypair generation + shared-secret + key derivation time
  - comp_a2  : Alice's shared-secret + key derivation + AES-encrypt time
  - comp_b2  : Bob's AES-decrypt time
  - comp_total = sum of the above  -> "computational delay"
  - comm_delay : time from Alice publishing the ciphertext to Bob receiving it
                 -> "transmission/communication delay"

Output: results_case5.csv
"""

import time
import json
import base64
import csv
import queue

import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives.asymmetric import ec

from dh_common import (
    ECC_CURVES, DH_KEYSIZES, gen_dh_params,
    ecdh_keypair, ecdh_load_peer, ecdh_exchange,
    dh_keypair, dh_load_peer, dh_exchange,
    derive_aes_key, aes_encrypt, aes_decrypt,
)

BROKER = "localhost"
PORT = 1883
MESSAGE_SIZES = [50, 100, 150, 200, 250]
NUM_SAMPLES = 100  # increase/decrease for quicker test runs

b64e = lambda b: base64.b64encode(b).decode()
b64d = lambda s: base64.b64decode(s)


def make_client(client_id, on_message):
    c = mqtt.Client(client_id=client_id, protocol=mqtt.MQTTv311)
    c.on_message = on_message
    c.connect(BROKER, PORT, 60)
    c.loop_start()
    return c


def run_case(algo_name, csv_writer):
    bob_q = queue.Queue()
    alice_q = queue.Queue()

    def bob_on_message(client, userdata, msg):
        bob_q.put((msg.topic, json.loads(msg.payload)))

    def alice_on_message(client, userdata, msg):
        alice_q.put((msg.topic, json.loads(msg.payload)))

    bob = make_client(f"bob_{algo_name}", bob_on_message)
    alice = make_client(f"alice_{algo_name}", alice_on_message)

    bob.subscribe("case5/bob/in")
    alice.subscribe("case5/alice/in")
    time.sleep(0.5)

    is_ecc = algo_name.startswith("ECC")
    if is_ecc:
        curve = ECC_CURVES[algo_name]
        params = None
    else:
        key_size = DH_KEYSIZES[algo_name]
        params = gen_dh_params(key_size)  # generate once, reuse (real DH usage)

    for msg_size in MESSAGE_SIZES:
        for sample in range(NUM_SAMPLES):
            payload = b"A" * msg_size

            # ---------- Alice: generate ephemeral key pair ----------
            t1 = time.perf_counter()
            if is_ecc:
                a_priv, a_pub = ecdh_keypair(curve)
            else:
                a_priv, a_pub = dh_keypair(params)
            t2 = time.perf_counter()
            comp_a1 = t2 - t1

            alice.publish("case5/bob/in", json.dumps({"pub": b64e(a_pub)}))

            # ---------- Bob: receive Alice's pub, gen own keypair, derive key ----------
            _, data = bob_q.get(timeout=30)
            t3 = time.perf_counter()
            if is_ecc:
                b_priv, b_pub = ecdh_keypair(curve)
                peer_pub = ecdh_load_peer(curve, b64d(data["pub"]))
                shared_b = ecdh_exchange(b_priv, peer_pub)
            else:
                b_priv, b_pub = dh_keypair(params)
                peer_pub = dh_load_peer(b64d(data["pub"]))
                shared_b = dh_exchange(b_priv, peer_pub)
            key_b = derive_aes_key(shared_b)
            t4 = time.perf_counter()
            comp_b1 = t4 - t3

            bob.publish("case5/alice/in", json.dumps({"pub": b64e(b_pub)}))

            # ---------- Alice: receive Bob's pub, derive key, encrypt message ----------
            _, data = alice_q.get(timeout=10)
            t5 = time.perf_counter()
            if is_ecc:
                peer_pub2 = ecdh_load_peer(curve, b64d(data["pub"]))
                shared_a = ecdh_exchange(a_priv, peer_pub2)
            else:
                peer_pub2 = dh_load_peer(b64d(data["pub"]))
                shared_a = dh_exchange(a_priv, peer_pub2)
            key_a = derive_aes_key(shared_a)
            ciphertext = aes_encrypt(key_a, payload)
            t6 = time.perf_counter()
            comp_a2 = t6 - t5

            send_time = time.time()
            alice.publish("case5/bob/in", json.dumps({
                "ct": b64e(ciphertext),
                "t_send": send_time,
            }))

            # ---------- Bob: receive ciphertext, decrypt ----------
            _, data = bob_q.get(timeout=10)
            recv_time = time.time()
            t7 = time.perf_counter()
            _plaintext = aes_decrypt(key_b, b64d(data["ct"]))
            t8 = time.perf_counter()
            comp_b2 = t8 - t7

            comm_delay = recv_time - data["t_send"]
            comp_total = comp_a1 + comp_b1 + comp_a2 + comp_b2

            csv_writer.writerow([
                algo_name, msg_size, sample,
                comp_a1, comp_b1, comp_a2, comp_b2,
                comp_total, comm_delay,
            ])

        print(f"  [{algo_name}] msg_size={msg_size} done ({NUM_SAMPLES} samples)")

    bob.loop_stop()
    alice.loop_stop()
    bob.disconnect()
    alice.disconnect()


if __name__ == "__main__":
    with open("results_case5.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "algo", "msg_size", "sample",
            "comp_a1", "comp_b1", "comp_a2", "comp_b2",
            "comp_total", "comm_delay",
        ])
        for algo in list(ECC_CURVES.keys()) + list(DH_KEYSIZES.keys()):
            print(f"Running {algo} ...")
            run_case(algo, writer)
    print("Done. Results saved to results_case5.csv")