# Rapport : déploiement et supervision de sécurité avec Wazuh

**Ibrahima FALL**, formation Cybersécurité, Orange Digital Center / Sonatel Academy
Veille 3 : travaux pratiques Wazuh, novembre 2026

---

## Sommaire

1. [Contexte et objectifs](#1-contexte-et-objectifs)
2. [Architecture du laboratoire](#2-architecture-du-laboratoire)
3. [Préparation du réseau](#3-préparation-du-réseau)
4. [Installation du serveur Wazuh](#4-installation-du-serveur-wazuh)
5. [Déploiement des agents](#5-déploiement-des-agents)
6. [Intégration de Metasploitable 2 (Syslog)](#6-intégration-de-metasploitable-2-syslog)
7. [Vérification de la remontée des événements](#7-vérification-de-la-remontée-des-événements)
8. [Surveillance de l'intégrité des fichiers (FIM)](#8-surveillance-de-lintégrité-des-fichiers-fim)
9. [Détection des vulnérabilités](#9-détection-des-vulnérabilités)
10. [Évaluation de la configuration de sécurité (SCA)](#10-évaluation-de-la-configuration-de-sécurité-sca)
11. [Fonctionnement des decoders et des rules](#11-fonctionnement-des-decoders-et-des-rules)
12. [Use case 1 : brute force SSH](#12-use-case-1--brute-force-ssh)
13. [Use case 2 : règle personnalisée 100100](#13-use-case-2--règle-personnalisée-100100)
14. [Difficultés rencontrées et solutions](#14-difficultés-rencontrées-et-solutions)
15. [Conclusion](#15-conclusion)

---

## 1. Contexte et objectifs

Ce rapport présente la mise en place d'un laboratoire de supervision de sécurité construit autour de la plateforme **Wazuh**, dans le cadre de la Veille 3 de la formation Cybersécurité ODC. Cette veille prolonge les notions théoriques de la Veille 2 (architecture de Wazuh, collecte des logs, fonctionnement des decoders et des rules) en les appliquant sur un environnement réel, construit entièrement par mes soins.

L'objectif était double :

- déployer un laboratoire complet de quatre machines qui communiquent sur un même réseau ;
- démontrer la détection de plusieurs scénarios d'attaque ou d'anomalie dans le tableau de bord Wazuh.

## 2. Architecture du laboratoire

Le laboratoire repose sur quatre machines virtuelles VirtualBox, toutes connectées au même réseau privé hôte `192.168.100.0/24` :

| Machine | Rôle | Adresse IP |
|---|---|---|
| wazuh-srv (Ubuntu Server) | Manager + Indexer + Dashboard | 192.168.100.10 |
| ubuntu-srv (Ubuntu Server) | Serveur Linux supervisé (agent) | 192.168.100.11 |
| Metasploitable 2 | Machine vulnérable, source Syslog | 192.168.100.13 |
| Kali Linux | Machine attaquante (tests) | 192.168.100.20 |
| Poste Windows (hôte) | Client supervisé (agent `win-client`) | carte Host-Only |

![Les quatre VM dans VirtualBox](captures/01-virtualbox-lab.png)

Mon poste Windows personnel joue aussi le rôle de client supervisé (agent `win-client`), connecté au réseau du lab par la carte VirtualBox Host-Only.

Cette architecture correspond à ce qui était demandé : un serveur Wazuh qui centralise les événements, un serveur Linux et un poste Windows supervisés par agent, et une machine vulnérable qui sert de cible pour générer des alertes.

```
                     Réseau Host-Only 192.168.100.0/24
   ┌──────────────┬──────────────┬──────────────┬──────────────┐
   │              │              │              │              │
 wazuh-srv     ubuntu-srv   Metasploitable2    Kali        win-client
  .10            .11            .13            .20         (hôte Windows)
 Manager       agent         Syslog UDP/514  attaquant      agent
 Indexer        │              │                              │
 Dashboard ◄────┴──────────────┴──────────────────────────────┘
```

## 3. Préparation du réseau

La première étape a été de donner une adresse IP fixe à chaque machine sur le réseau du lab, puis de vérifier la connectivité.

Sur **wazuh-srv** et **ubuntu-srv**, avec Netplan (fichier complet : [`config/60-lab.yaml`](config/60-lab.yaml)) :

```bash
sudo tee /etc/netplan/60-lab.yaml > /dev/null <<'EOF'
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      addresses: [192.168.100.10/24]
EOF
sudo chmod 600 /etc/netplan/60-lab.yaml
sudo netplan apply
ip -br a
```

L'adresse `192.168.100.11/24` a été utilisée pour ubuntu-srv.

Sur **Metasploitable 2**, avec le fichier `/etc/network/interfaces` :

```
auto eth0
iface eth0 inet static
address 192.168.100.13
netmask 255.255.255.0
```

```bash
sudo /etc/init.d/networking restart
```

**Première difficulté.** Le ping entre ubuntu-srv et wazuh-srv échouait avec « Destination Host Unreachable », alors que les deux adresses étaient bien configurées. La cause : l'adaptateur réseau d'une des machines était branché sur un ancien réseau virtuel au lieu du réseau Host-Only partagé. Après correction de l'Adaptateur 2 sur chaque VM (Réseau privé hôte, même nom de réseau), la communication est revenue :

![Ping entre ubuntu-srv et wazuh-srv](captures/02-ping-reseau.png)

Pour **Kali**, le même problème est revenu plus tard : la machine était éteinte et son adaptateur n'était pas sur le bon réseau. Une fois corrigé, j'ai attribué l'adresse à la main :

```bash
sudo ip addr flush dev eth1
sudo ip addr add 192.168.100.20/24 dev eth1
sudo ip link set eth1 up
ping -c 2 192.168.100.11
```

J'ai aussi dû retirer l'interface à NetworkManager, qui remettait l'adresse à zéro entre deux commandes :

```bash
sudo nmcli device set eth1 managed no
```

## 4. Installation du serveur Wazuh

Le serveur a été installé avec le script officiel, en version stable **4.14** :

```bash
sudo apt update && sudo apt install -y curl
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

L'assistant installe l'Indexer, le Manager puis le Dashboard. Une fois l'installation terminée, j'ai vérifié l'état des quatre services :

```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
```

Les quatre services répondent `active` : le serveur est opérationnel. Le tableau de bord est accessible à l'adresse `https://192.168.100.10`.

## 5. Déploiement des agents

### 5.1 Agent Linux (ubuntu-srv)

L'agent a été installé avec le paquet DEB officiel. Le manager est désigné par **son adresse IP** (un nom symbolique avait d'abord fait échouer l'enregistrement) :

```bash
wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.9-1_amd64.deb
sudo WAZUH_MANAGER='192.168.100.10' WAZUH_AGENT_GROUP='default' \
     WAZUH_AGENT_NAME='ubuntu-srv' dpkg -i ./wazuh-agent_4.14.9-1_amd64.deb
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
```

### 5.2 Agent Windows (win-client)

Sur mon poste Windows, en PowerShell administrateur :

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.9-1.msi -OutFile $env:tmp\wazuh-agent
msiexec.exe /i $env:tmp\wazuh-agent /q WAZUH_MANAGER='192.168.100.10' WAZUH_AGENT_GROUP='default' WAZUH_AGENT_NAME='win-client'
NET START WazuhSvc
```

![Enregistrement de l'agent Windows](captures/04-agent-windows.png)

### 5.3 Vérification

```bash
sudo /var/ossec/bin/agent_control -l
```

```
ID: 000, Name: wazuh-srv (server), IP: 127.0.0.1, Active/Local
ID: 001, Name: ubuntu-srv, IP: any, Active
ID: 002, Name: win-client, IP: any, Active
```

Les deux agents apparaissent aussi comme « active » dans le tableau de bord (page Agents), avec leur système d'exploitation détecté automatiquement.

## 6. Intégration de Metasploitable 2 (Syslog)

Metasploitable 2 est trop ancien pour un agent Wazuh moderne. J'ai donc choisi, comme le permettait la consigne, d'envoyer ses journaux en **Syslog**, directement vers le Manager, en UDP sur le port 514.

Sur **wazuh-srv**, déclaration de la source dans la configuration du Manager (bloc complet : [`config/ossec-manager-syslog.xml`](config/ossec-manager-syslog.xml)) :

```bash
sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak
sudo python3 - <<'EOF'
p='/var/ossec/etc/ossec.conf'
s=open(p).read()
block='''  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>192.168.100.13</allowed-ips>
  </remote>
'''
i=s.rfind('</ossec_config>')
open(p,'w').write(s[:i]+block+s[i:])
EOF
sudo ufw allow 514/udp
sudo systemctl restart wazuh-manager
```

Sur **Metasploitable**, envoi des journaux vers le serveur :

```bash
echo '*.* @192.168.100.10' | sudo tee -a /etc/syslog.conf
sudo /etc/init.d/sysklogd restart
logger "test wazuh"
```

La réception a été validée côté serveur avec `tcpdump` :

```bash
sudo tcpdump -ni enp0s8 udp port 514 -c 5
```

![Paquets Syslog reçus de Metasploitable](captures/05-syslog-tcpdump.png)

Les paquets capturés confirment l'arrivée des messages Syslog de `192.168.100.13` vers le Manager, avec les catégories `authpriv.notice` et `authpriv.error` (événements d'authentification de la machine).

Le processus `wazuh-remoted` écoute bien sur le port 514, et les événements de Metasploitable apparaissent dans les journaux du Manager :

![wazuh-remoted en écoute, alertes de 192.168.100.13](captures/06-syslog-alerts-log.png)

![archives.log : événements bruts de Metasploitable](captures/07-syslog-archives.png)

**Pourquoi Syslog plutôt qu'un agent ?** Metasploitable 2 repose sur un noyau Linux trop ancien pour les bibliothèques de l'agent Wazuh 4.x. Le Syslog UDP, lui, est supporté partout : c'est la solution la plus simple et la plus fiable pour une machine *legacy*.

## 7. Vérification de la remontée des événements

Une fois les trois sources en place (deux agents actifs, une source Syslog), la page **Overview** du tableau de bord confirme que les événements remontent : deux agents actifs, aucun déconnecté, et des alertes classées par sévérité sur les dernières 24 heures.

![Overview du tableau de bord Wazuh](captures/03-dashboard-overview.png)

## 8. Surveillance de l'intégrité des fichiers (FIM)

Le module **FIM** (*File Integrity Monitoring*) a été activé sur l'agent ubuntu-srv, en surveillant un répertoire de test en temps réel (configuration : [`config/ossec-agent-fim.xml`](config/ossec-agent-fim.xml)) :

```bash
mkdir -p /home/vboxuser/fim_test
sudo sed -i '0,/<syscheck>/s|<syscheck>|<syscheck>\n    <directories realtime="yes" check_all="yes" report_changes="yes">/home/vboxuser/fim_test</directories>|' /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-agent
```

Pour valider, trois opérations successives sur un fichier de ce répertoire :

```bash
echo "v1" > /home/vboxuser/fim_test/secret.txt
sleep 5
echo "v2" > /home/vboxuser/fim_test/secret.txt
sleep 5
rm /home/vboxuser/fim_test/secret.txt
```

Le module File Integrity Monitoring a bien détecté les trois événements sur `secret.txt` : **ajout** (*added*), **modification** (*modified*) et **suppression** (*deleted*), chacun horodaté et associé à une règle Wazuh distincte.

## 9. Détection des vulnérabilités

Le module **Vulnerability Detection** est activé dans la configuration du Manager :

```bash
sudo grep -A3 "<vulnerability-detection>" /var/ossec/etc/ossec.conf
```

![Module Vulnerability Detection activé](captures/08-vulnerability-detection.png)

Ce module s'appuie sur l'inventaire collecté par **Syscollector** (paquets installés, version du système). Pour l'agent ubuntu-srv, le tableau de bord affiche :

| Sévérité | Nombre |
|---|---|
| Critique | 152 |
| Haute | 861 |
| Moyenne | 99 |
| Basse | 7 |
| En attente d'évaluation | 1 390 |

Le paquet le plus concerné est `linux-image-7.0.0-43-generic`, c'est-à-dire le noyau du système Ubuntu de cette machine.

Ces chiffres décrivent l'inventaire logiciel à la date du scan. Ils ne veulent pas dire que chaque vulnérabilité est exploitable sur la machine, mais ils donnent une base pour la remédiation : mettre à jour en priorité les paquets touchés par des CVE critiques.

## 10. Évaluation de la configuration de sécurité (SCA)

Le module **SCA** (*Security Configuration Assessment*) compare la configuration de chaque machine à un référentiel **CIS** (*Center for Internet Security*).

Sur l'agent Windows (win-client), le scan *CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0* donne :

| Résultat | Nombre |
|---|---|
| Contrôles réussis | 117 |
| Contrôles échoués | 356 |
| Non applicables | 9 |
| **Score de conformité** | **24 %** |

Sur l'agent ubuntu-srv, le module SCA n'a pas produit de résultat (« No scans available »). L'explication la plus probable : la version d'Ubuntu installée est trop récente pour qu'une politique CIS correspondante existe déjà dans le ruleset Wazuh. Faute de temps pour régler ce point, je me suis appuyé sur le résultat Windows pour illustrer le module, et je documente cette limite ici.

## 11. Fonctionnement des decoders et des rules

Wazuh transforme un journal brut en alerte en deux temps :

1. le **decoder** analyse la ligne de log et en extrait les champs utiles (programme source, utilisateur, adresse IP, port) ;
2. le résultat est comparé aux conditions d'une ou plusieurs **rules**. Si une condition correspond, une alerte est générée avec un niveau de sévérité et un identifiant unique.

J'ai illustré ce mécanisme avec `wazuh-logtest`, en soumettant un échec d'authentification SSH :

```bash
sudo /var/ossec/bin/wazuh-logtest
```

```
Nov 18 17:13:40 ubuntuserver sshd[20267]: Failed password for vboxuser from 192.168.100.20 port 49688 ssh2
```

![wazuh-logtest : pré-décodage, décodage, règles](captures/09-wazuh-logtest.png)

L'outil affiche les trois phases attendues :

- **pré-décodage** : extraction de l'horodatage et du programme `sshd` ;
- **décodage** : identification de l'utilisateur `vboxuser` et de l'adresse source `192.168.100.20` ;
- **filtrage par les règles** : la règle **5760**, niveau 5, « sshd: authentication failed ».

C'est cette règle qui, répétée plusieurs fois en peu de temps, déclenche une règle de corrélation de niveau supérieur : c'est le mécanisme observé dans le use case 1.

## 12. Use case 1 : brute force SSH

**Scénario.** Depuis Kali (`192.168.100.20`), attaque par liste de mots de passe contre le compte `vboxuser` d'ubuntu-srv (`192.168.100.11`) avec Hydra :

```bash
printf "123456\nadmin\npassword\nroot\nqwerty\nletmein\nabc123\nazerty1\nwelcome\nsoleil\nmotdepasse\ndakar2026\n" > pass.txt
hydra -l vboxuser -P pass.txt -t 4 -V ssh://192.168.100.11
```

Hydra a testé les 12 mots de passe sans en trouver de valide. Cela n'empêche pas la détection : c'est la **répétition des échecs** qui est visée.

Dans le tableau de bord, **Threat Hunting**, filtré sur l'agent ubuntu-srv avec `rule.id: 5763` :

| Champ | Valeur |
|---|---|
| Description | sshd: brute force trying to get access to the system. Authentication failed. |
| Niveau | 10 |
| Groupes | `authentication_failures`, `sshd`, `syslog` |
| MITRE ATT&CK | Credential Access, Brute Force (**T1110**) |

Wazuh a bien **corrélé** plusieurs échecs d'authentification rapprochés (règle 5760, niveau 5) en une seule alerte plus grave (règle 5763, niveau 10).

## 13. Use case 2 : règle personnalisée 100100

La consigne demandait d'écrire sa propre règle avec un identifiant à partir de 100000. J'ai créé la règle suivante sur wazuh-srv ([`config/local_rules.xml`](config/local_rules.xml)) :

```xml
<group name="local,syscheck,">
  <rule id="100100" level="12">
    <if_sid>550</if_sid>
    <field name="file">fim_test</field>
    <description>TP Wazuh : modification d'un fichier sensible ($(file))</description>
  </rule>
</group>
```

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

**Logique de la règle.**

- `if_sid 550` : elle part de la règle native 550 (« Integrity checksum changed »), générée par le module FIM quand un fichier surveillé est modifié ;
- `field file = fim_test` : elle ne garde que les événements qui concernent mon répertoire de test ;
- `level 12` : l'alerte est relevée au niveau 12, avec une description qui reprend le nom du fichier (`$(file)`).

**Déclenchement** sur ubuntu-srv :

```bash
echo "v1" > /home/vboxuser/fim_test/secret.txt
sleep 5
echo "v2" > /home/vboxuser/fim_test/secret.txt
```

**Résultat** dans Threat Hunting, filtré sur `rule.id: 100100` : « TP Wazuh : modification d'un fichier sensible (/home/vboxuser/fim_test/secret.txt) », niveau 12, groupes `local` et `syscheck`. La règle personnalisée fonctionne : elle s'ajoute à l'alerte native 550 et cible précisément les fichiers du répertoire surveillé.

## 14. Difficultés rencontrées et solutions

| Difficulté | Cause | Solution |
|---|---|---|
| Ping impossible entre ubuntu-srv et wazuh-srv malgré des IP correctes | Adaptateur VirtualBox pas rattaché au bon réseau Host-Only | Reconfiguration de l'Adaptateur 2 sur chaque VM |
| Enregistrement des agents resté en attente | `WAZUH_MANAGER` réglé sur un nom symbolique au lieu de l'IP du serveur | Réinstallation avec l'IP exacte (`192.168.100.10`) |
| IP de Kali réinitialisée entre deux commandes | NetworkManager reprenait la main sur l'interface | `nmcli device set eth1 managed no` |
| SCA vide sur ubuntu-srv | Pas de politique CIS pour cette version d'Ubuntu (probable) | Limite documentée, démonstration sur l'agent Windows |
| `apt update` en erreur sur wazuh-srv | Miroir Ubuntu en cours de synchronisation | Sans lien avec Wazuh, sans conséquence |

## 15. Conclusion

Ce projet m'a permis de déployer de bout en bout un laboratoire de supervision Wazuh fonctionnel :

- un serveur qui regroupe Manager, Indexer et Dashboard ;
- deux agents actifs (Linux et Windows) ;
- une intégration Syslog pour une machine *legacy* ;
- les modules FIM, détection des vulnérabilités et SCA activés.

Au-delà de l'installation, j'ai observé concrètement le mécanisme decoders + rules qui transforme un journal brut en alerte exploitable, et démontré deux scénarios de détection : un brute force SSH détecté nativement par la règle **5763**, et une modification de fichier sensible détectée par une règle que j'ai écrite et testée (**100100**).

À l'échelle d'un lab personnel, ce travail illustre les mécanismes centraux d'un SOC basé sur Wazuh : collecte centralisée, enrichissement par des règles de corrélation et restitution dans un tableau de bord unique.
