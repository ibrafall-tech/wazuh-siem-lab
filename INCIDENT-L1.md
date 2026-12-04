# Analyse d'incident : le point de vue de l'analyste SOC L1

> Complément du [lab Wazuh](README.md) : un exercice de **tri d'alertes SIEM** (lab « Sécurité défensive », Orange Digital Center, 16 novembre 2026). Je joue l'analyste de niveau 1 : trier cinq alertes, séparer les faits des hypothèses, qualifier l'incident et décider de l'escalade. Puis je traduis ce que j'ai appris en **règles de corrélation Wazuh**.

> ℹ️ Le SIEM de l'exercice est un environnement de démonstration (alertes datées du 16 juillet 2021). Le schéma ci-dessous est tiré de mon rapport ; les captures de l'énoncé ne sont pas reproduites.

---

## Le journal à trier

![Chronologie de l'incident](captures/17-chronologie-incident-l1.svg)

Le journal est classé du plus récent au plus ancien : je le lis **de bas en haut** pour suivre l'ordre réel des faits.

| # | Heure | Message du SIEM | Catégorie |
|---|---|---|---|
| 1 | 02:30:20 | Logon Failure: Specified Account's Password Has Expired (535) | Suspicious |
| 2 | 02:43:20 | Multiple failed login attempts from John Doe | Suspicious |
| 3 | 02:43:22 | The user John Doe logged in successfully (4624) | Suspicious |
| 4 | 05:25:28 | Unauthorized connection attempt from 143.110.250.149 to port 22 | Attack |
| 5 | 05:27:00 | Successful SSH authentication to port 22 from 143.110.250.149 | Attack |

Le tableau de bord montre aussi les pays d'origine des connexions. Je ne m'en sers que comme indice : une IP peut passer par un VPN ou un hébergeur à l'étranger.

## Faits et hypothèses

| Série | Ce que le journal montre | Ce que j'en déduis |
|---|---|---|
| **John Doe** (02:30 → 02:43) | Mot de passe expiré, échecs répétés, puis succès 2 secondes après | Deux lectures possibles : force brute qui réussit, **ou** utilisateur qui change son mot de passe expiré et tâtonne. Sans IP ni poste source, je ne tranche pas. |
| **143.110.250.149** (05:25 → 05:27) | Tentative refusée sur SSH, puis authentification réussie 1 min 30 plus tard | **Le point le plus grave** : un accès SSH externe a réussi. Identifiants valides ou faille : ça va dans le sens d'une compromission, sans la prouver. |
| **Lien entre les deux ?** | 2 h 40 d'écart, ni IP ni compte commun ; 535 et 4624 sont des événements Windows, le SSH vise souvent un Linux | Relier les deux serait un raccourci. Première question à poser : **quel compte** a ouvert la session SSH à 05:27:00 ? |

## Qualification et décision

| Élément | Évaluation |
|---|---|
| Statut | Incident suspecté, forte probabilité, à confirmer |
| Criticité | **Élevée** : accès SSH externe réussi sur un serveur |
| MITRE ATT&CK (hypothèses) | T1110 Brute Force · T1078 Valid Accounts · T1021.004 Remote Services: SSH |
| Décision | **Escalade immédiate vers le L2** |

**Avant d'escalader, le L1 rassemble :** réputation de l'IP (VirusTotal, AbuseIPDB, en gardant en tête qu'une IP cloud jetable peut paraître propre), autorisation éventuelle de cette IP (liste blanche, VPN, prestataire), compte utilisé pour la session SSH, confirmation auprès de John Doe, et un ticket avec heures, IP, compte, source des journaux et actions faites.

## Plan de réponse (avec le L2, si l'incident est confirmé)

| Phase | Actions |
|---|---|
| **Confinement** | Bloquer l'IP au pare-feu et dans l'IDS, fermer les sessions SSH ouvertes, isoler le serveur si l'activité malveillante est confirmée, désactiver temporairement le compte de John Doe |
| **Éradication** | Réinitialiser le mot de passe et activer la MFA ; chercher la persistance (comptes créés, clés SSH ajoutées, tâches planifiées, fichiers déposés) ; revoir les commandes exécutées depuis 05:27:00 |
| **Récupération** | Restaurer une sauvegarde saine si le serveur a été modifié, puis surveillance renforcée |

## Des recommandations aux règles Wazuh

Le journal de l'exercice manquait de deux choses : une corrélation « échecs puis succès » et une alerte dédiée aux connexions SSH externes. Côté Linux, Wazuh fournit déjà la règle **40112** (*Multiple authentication failures followed by a success*). Je propose son équivalent Windows et une alerte SSH, dans [config/local_rules-correlation-l1.xml](config/local_rules-correlation-l1.xml) :

```xml
<rule id="100110" level="12" timeframe="900">
  <if_sid>60106</if_sid>                 <!-- connexion Windows réussie -->
  <if_matched_sid>60204</if_matched_sid> <!-- rafale d'échecs Windows -->
  <same_field>win.eventdata.targetUserName</same_field>
  <description>Windows : plusieurs echecs de connexion puis un succes pour $(win.eventdata.targetUserName)</description>
</rule>

<rule id="100111" level="10">
  <if_sid>5715</if_sid>                  <!-- authentification SSH réussie -->
  <srcip>!192.168.100.0/24</srcip>       <!-- hors du réseau du lab -->
  <description>SSH : authentification reussie depuis une IP externe ($(srcip))</description>
</rule>
```

> Statut : **proposition**, pas encore rejouée dans le lab. Prochaine étape : la valider avec `wazuh-logtest`, puis rejouer le scénario (Hydra contre ubuntu-srv, échecs puis succès sur le poste Windows).

Autres recommandations : SSH limité à des IP de confiance ou à un VPN, connexion root interdite, authentification par clé ; enrichissement automatique des alertes avec la réputation de l'IP ; IP source ajoutée aux journaux de connexion Windows pour pouvoir relier les événements.

## Ce que j'en retiens

- **Une alerte isolée ne dit presque rien.** Les lignes 2 et 3 seules ressemblent à un oubli de mot de passe ; c'est le rapprochement avec le reste du journal qui change le niveau d'inquiétude.
- **La réputation d'une IP ne suffit pas.** Une adresse absente des listes noires peut quand même être malveillante.
- **Toujours chercher l'information manquante avant de conclure** : ici, l'IP source des connexions Windows et le compte de la session SSH.
