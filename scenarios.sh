#!/usr/bin/env bash
# Scénarios de test du lab Wazuh — à lancer UNIQUEMENT dans un laboratoire isolé.
# Chaque bloc indique la machine sur laquelle l'exécuter.

# ---------------------------------------------------------------
# Use case 1 — Brute force SSH (depuis Kali 192.168.100.20)
# Détection attendue : règle 5763 (niveau 10, MITRE T1110)
# ---------------------------------------------------------------
brute_force_ssh() {
  printf "123456\nadmin\npassword\nroot\nqwerty\nletmein\nabc123\nazerty1\nwelcome\nsoleil\nmotdepasse\ndakar2026\n" > pass.txt
  hydra -l vboxuser -P pass.txt -t 4 -V ssh://192.168.100.11
}

# ---------------------------------------------------------------
# FIM + règle personnalisée 100100 (sur ubuntu-srv)
# Détection attendue : 554 (added), 550 + 100100 (modified), 553 (deleted)
# ---------------------------------------------------------------
fim_test() {
  mkdir -p /home/vboxuser/fim_test
  echo "v1" > /home/vboxuser/fim_test/secret.txt
  sleep 5
  echo "v2" > /home/vboxuser/fim_test/secret.txt
  sleep 5
  rm /home/vboxuser/fim_test/secret.txt
}

# ---------------------------------------------------------------
# Syslog (sur Metasploitable 2)
# ---------------------------------------------------------------
syslog_test() {
  logger "test wazuh"
}

case "$1" in
  brute) brute_force_ssh ;;
  fim)   fim_test ;;
  syslog) syslog_test ;;
  *) echo "Usage : $0 {brute|fim|syslog}" ;;
esac
