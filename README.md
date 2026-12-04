# Wazuh SIEM Lab : supervision de sécurité de bout en bout

> Déploiement d'un laboratoire **Wazuh 4.14** complet (Manager, Indexer, Dashboard), avec agents Linux et Windows, collecte Syslog d'une machine *legacy*, FIM, détection de vulnérabilités, SCA (CIS), et deux scénarios de détection : un brute force SSH et une règle personnalisée.

Projet réalisé dans le cadre de la formation **Cybersécurité, Orange Digital Center / Sonatel Academy** (Veille 3).

> ⚠️ **Avertissement.** Projet **pédagogique**. Toutes les attaques sont lancées dans un laboratoire VirtualBox **isolé**, contre mes propres machines. Ne reproduisez ces manipulations que dans votre propre lab.

---

## 📄 Le rapport complet

👉 **[Lire le rapport technique (RAPPORT.md)](RAPPORT.md)** : architecture, installation pas à pas, modules, use cases et difficultés rencontrées.

👉 **[Extension Sysmon (SYSMON.md)](SYSMON.md)** : Sysmon sur l'agent Windows, scénario Mimikatz contre LSASS et alerte de niveau 15.

👉 **[Analyse d'incident L1 (INCIDENT-L1.md)](INCIDENT-L1.md)** : tri de cinq alertes SIEM, qualification, escalade, et règles de corrélation qui en découlent.

---

## En une image

![Overview Wazuh](captures/03-dashboard-overview.png)

Deux agents actifs, une source Syslog, et les alertes classées par sévérité sur 24 heures.

## Architecture

| Machine | Rôle | IP |
|---|---|---|
| wazuh-srv (Ubuntu Server) | Manager + Indexer + Dashboard | 192.168.100.10 |
| ubuntu-srv (Ubuntu Server) | Serveur Linux supervisé (agent) | 192.168.100.11 |
| Metasploitable 2 | Machine vulnérable, envoi Syslog UDP/514 | 192.168.100.13 |
| Kali Linux | Attaquant | 192.168.100.20 |
| Poste Windows | Client supervisé (agent `win-client`) | Host-Only |

## Ce qui est démontré

| Module / scénario | Résultat |
|---|---|
| **Agents** Linux + Windows | 2 agents actifs, OS détectés automatiquement |
| **Syslog** (Metasploitable 2) | Journaux `authpriv` reçus et analysés par le Manager |
| **FIM** | Ajout, modification et suppression de `secret.txt` détectés en temps réel |
| **Vulnerability Detection** | 152 CVE critiques et 861 hautes sur ubuntu-srv (noyau en tête) |
| **SCA** (CIS Windows 11 v3.0.0) | 117 réussis / 356 échoués, score de 24 % |
| **Decoders & rules** | `wazuh-logtest` : pré-décodage, décodage, puis règle 5760 |
| **Use case 1 : brute force SSH** (Hydra) | Règle **5763**, niveau 10, MITRE **T1110** |
| **Use case 2 : règle perso** | Règle **100100**, niveau 12, modification d'un fichier sensible |
| **Extension Sysmon** (agent Windows) | 77 événements Sysmon en 24 h ; Mimikatz bloqué par la protection de LSASS ; alerte **92213**, niveau 15, MITRE **T1105** |
| **Analyse d'incident L1** (exercice SIEM) | Incident qualifié, escalade au L2, règles de corrélation 100110 et 100111 proposées |

## La règle personnalisée

```xml
<group name="local,syscheck,">
  <rule id="100100" level="12">
    <if_sid>550</if_sid>
    <field name="file">fim_test</field>
    <description>TP Wazuh : modification d'un fichier sensible ($(file))</description>
  </rule>
</group>
```

Elle part de la règle FIM native 550 (« Integrity checksum changed ») et la restreint au répertoire surveillé, en relevant la sévérité au niveau 12.

## Contenu du dépôt

```
.
├── RAPPORT.md                     Le rapport technique complet
├── SYSMON.md                      Extension : Sysmon sur l'agent Windows
├── INCIDENT-L1.md                 Analyse d'incident côté analyste SOC L1
├── README.md                      Ce fichier
├── scenarios.sh                   Les scénarios de test (brute force, FIM, syslog)
├── config/
│   ├── local_rules.xml            Règle personnalisée 100100
│   ├── ossec-manager-syslog.xml   Réception Syslog UDP/514 (manager)
│   ├── ossec-agent-fim.xml        Surveillance FIM temps réel (agent)
│   ├── ossec-agent-sysmon.xml     Lecture du canal Sysmon (agent Windows)
│   ├── local_rules-correlation-l1.xml  Règles « échecs puis succès » et SSH externe
│   └── 60-lab.yaml                Adressage Netplan du lab
└── captures/                      Les captures d'écran du rapport
```

## Reproduire le lab (résumé)

```bash
# 1. Serveur (wazuh-srv)
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a

# 2. Agent Linux (ubuntu-srv)
sudo WAZUH_MANAGER='192.168.100.10' WAZUH_AGENT_NAME='ubuntu-srv' dpkg -i ./wazuh-agent_4.14.9-1_amd64.deb
sudo systemctl enable --now wazuh-agent

# 3. Règle personnalisée (wazuh-srv)
sudo cp config/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager

# 4. Scénarios
./scenarios.sh brute   # depuis Kali
./scenarios.sh fim     # sur ubuntu-srv
```

Le détail de chaque étape (agent Windows, Syslog, FIM, vulnérabilités, SCA) est dans le [rapport](RAPPORT.md).

## Leçons retenues

- **Le réseau d'abord.** La plupart des blocages venaient d'adaptateurs VirtualBox branchés sur le mauvais réseau, pas de Wazuh.
- **IP plutôt que nom** pour `WAZUH_MANAGER` : sans DNS dans le lab, un nom symbolique bloque l'enregistrement des agents.
- **Syslog pour le legacy.** Quand un agent n'est pas installable, l'envoi Syslog reste une solution simple et fiable.
- **La corrélation fait la différence.** Un échec SSH isolé vaut un niveau 5 ; une rafale d'échecs devient un niveau 10 associé à MITRE T1110.
- **Un agent déconnecté perd des événements.** Le test Mimikatz a été journalisé par Sysmon, mais jamais reçu par le serveur : la disponibilité des agents se surveille aussi.
- **Une alerte critique se vérifie.** La règle 92213 (niveau 15) a été déclenchée par la mise à jour légitime d'Edge.
- **Séparer les faits des hypothèses.** Au tri L1, « plusieurs échecs puis un succès » peut être une attaque ou un utilisateur qui tâtonne : c'est la corrélation avec le reste du journal qui décide de l'escalade.

## Projets liés

- 🛡️ [snort3-ids-lab](https://github.com/ibrafall-tech/snort3-ids-lab) : IDS réseau avec Snort 3 compilé depuis les sources
- 🛡️ [suricata-ids-lab](https://github.com/ibrafall-tech/suricata-ids-lab) : IDS réseau avec Suricata 8, comparé à Snort
- 🔎 [osquery-endpoint-lab](https://github.com/ibrafall-tech/osquery-endpoint-lab) : investigation d'un poste Windows avec osquery et simulation de détection
- 🔍 [dll-hijacking-dfir](https://github.com/ibrafall-tech/dll-hijacking-dfir) : DLL hijacking, exploitation et analyse DFIR

## Auteur

**Ibrahima FALL**, formation Cybersécurité, Orange Digital Center / Sonatel Academy

## Licence

[MIT](LICENSE)
