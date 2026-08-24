#!/usr/bin/env python3
"""
Detector de Força Bruta em SSH
Projeto de portfólio - SOC / Blue Team
"""

import re
from collections import defaultdict
from datetime import datetime, timedelta

LOG_FILE = "/var/log/auth.log"
THRESHOLD = 5          # número de tentativas para gerar alerta
TIME_WINDOW = 120      # minutos

def detect_bruteforce():
    failed_attempts = defaultdict(list)
    pattern = r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"

    try:
        with open(LOG_FILE, "r") as f:
            for line in f:
                match = re.search(pattern, line)
                if match:
                    ip = match.group(2)
                    try:
                        # Formato do Ubuntu 24.04: 2026-08-24T12:13:32.079544+00:00
                        date_str = line.split()[0]
                        timestamp = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                        failed_attempts[ip].append(timestamp)
                    except Exception:
                        continue
    except PermissionError:
        print("Erro: execute o script com sudo")
        return

    print("\n=== Detector de Força Bruta SSH ===\n")
    now = datetime.now().astimezone()
    detected = False

    for ip, times in failed_attempts.items():
        recent = [t for t in times if now - t < timedelta(minutes=TIME_WINDOW)]
        count = len(recent)

        if count >= THRESHOLD:
            print(f"[ALERTA] Possível ataque de força bruta detectado!")
            print(f"IP de origem : {ip}")
            print(f"Tentativas   : {count}")
            print(f"Última       : {recent[-1].strftime('%Y-%m-%d %H:%M:%S')}")
            print("-" * 50)
            detected = True

    if not detected:
        print("Nenhuma atividade suspeita detectada no momento.")
        print(f"Configuração atual → Limite: {THRESHOLD} tentativas | Janela: {TIME_WINDOW} min")

if __name__ == "__main__":
    detect_bruteforce()