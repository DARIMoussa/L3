# 🔐 L3 — Système RBAC Sécurisé · BMI Industrie

> **Projet AI4BMI** — Livrable 3 · Contrôle d'accès basé sur les rôles avec MFA, JWT et SSL/TLS

---

## 📋 Description

Application web de démonstration d'un système **RBAC complet** (Role-Based Access Control) développée en Python/Flask dans le cadre du projet de cybersécurité industrielle AI4BMI de BMI Industrie.

### Ce que fait cette application

- ✅ **Authentification sécurisée** — Login + MFA (TOTP / Google Authenticator) + JWT HS256
- ✅ **RBAC complet** — 4 rôles, 22 permissions granulaires, principe du moindre privilège
- ✅ **SSL/TLS** — Communications chiffrées via certificat RSA 4096 bits
- ✅ **Anti-brute force** — Verrouillage après 5 tentatives échouées (300s)
- ✅ **Journal d'audit** — Traçabilité complète de chaque accès (autorisé ou refusé)
- ✅ **Interface d'administration** — Gestion des utilisateurs (réservée au rôle admin)
- ✅ **Démonstration RBAC en temps réel** — Test de permissions depuis l'interface

---

## 🗂️ Structure du projet

```
L3/
├── L3_rbac_app.py        # Application principale (fichier unique)
├── cert.pem              # Certificat SSL (à générer — voir ci-dessous)
├── key.pem               # Clé privée SSL (à générer — voir ci-dessous)
├── requirements.txt      # Dépendances Python
└── README.md             # Ce fichier
```

---

## ⚙️ Installation et lancement

### Prérequis

- Python 3.8 ou supérieur
- pip
- OpenSSL (déjà installé sur Linux/macOS — inclus dans Git Bash sur Windows)

---

### Étape 1 — Cloner le dépôt

```bash
git clone https://github.com/<votre-username>/<votre-repo>.git
cd <votre-repo>
```

---

### Étape 2 — Installer les dépendances Python

```bash
pip install -r requirements.txt
```

> **Sur Kali Linux / Debian (si erreur "externally managed") :**
> ```bash
> pip install -r requirements.txt --break-system-packages
> ```

---

### Étape 3 — Générer le certificat SSL

Cette étape est **obligatoire** — le fichier `cert.pem` et `key.pem` ne sont pas inclus dans le dépôt (sécurité).

```bash
openssl req -x509 -newkey rsa:4096 \
  -keyout key.pem -out cert.pem \
  -days 365 -nodes \
  -subj "/C=BJ/ST=Littoral/L=Cotonou/O=BMI Industrie/CN=localhost"
```

> **Sur Windows (PowerShell / Git Bash)**, la commande est identique si OpenSSL est installé.

Vous obtiendrez deux fichiers dans le dossier courant :
- `cert.pem` — le certificat public
- `key.pem` — la clé privée (**ne jamais partager ni committer**)

---

### Étape 4 — Lancer l'application

```bash
python3 L3_rbac_app.py
```

> Sur Windows : `python L3_rbac_app.py`

Le terminal affichera :

```
============================================================
  L3 - BMI RBAC — Contrôle d'accès
============================================================

  URL : https://localhost:5001

  Comptes de test :
    admin_bmi            → admin
    technicien_01        → technicien
    data_scientist       → data_scientist
    chef_atelier         → chef_atelier
============================================================
```

---

### Étape 5 — Ouvrir dans le navigateur

Accédez à : **`https://localhost:5001`**

> ⚠️ **Avertissement certificat auto-signé** — C'est normal.
> - **Firefox** → cliquez "Avancé" → "Accepter le risque et continuer"
> - **Chrome** → cliquez "Avancé" → "Continuer vers localhost (dangereux)"

---

## 👤 Comptes de test

| Utilisateur | Mot de passe | Rôle | Permissions |
|---|---|---|---|
| `admin_bmi` | `Adm!n_BMI_2026#Secure` | ADMIN | 22/22 — accès total |
| `chef_atelier` | `Ch3f@Atel!er_BMI#26` | CHEF_ATELIER | 11/22 |
| `technicien_01` | `T3ch_BMI@Kuka2026!` | TECHNICIEN | 8/22 |
| `data_scientist` | `Dat@Sc!ence_BMI#2026` | DATA_SCIENTIST | 9/22 |

---

## 🔐 Authentification MFA (TOTP)

L'application utilise une authentification à deux facteurs via **TOTP** (Time-based One-Time Password), compatible Google Authenticator.

### Option A — Code TOTP automatique (démonstration)

Une route de démonstration génère automatiquement le code TOTP actuel :

```
https://localhost:5001/get_totp/<username>
```

Exemple :
```
https://localhost:5001/get_totp/admin_bmi
```

Réponse :
```json
{
  "utilisateur": "admin_bmi",
  "code_totp": "482916",
  "expire_dans": "12s",
  "note": "Route de démo uniquement — supprimer en production"
}
```

Copiez le `code_totp` et collez-le dans le champ MFA du login.

### Option B — Google Authenticator (authentique)

1. Après le login, scannez le QR code affiché avec Google Authenticator
2. Utilisez le code à 6 chiffres généré par l'application

---

## 🗺️ Matrice des droits RBAC

| Permission | Description | ADMIN | CHEF | TECHNICIEN | DATA_SCI |
|---|---|:---:|:---:|:---:|:---:|
| `capteurs.lire` | Lire les capteurs en temps réel | ✓ | ✓ | ✓ | ✓ |
| `capteurs.historique` | Historique des capteurs | ✓ | ✓ | — | ✓ |
| `capteurs.configurer` | Configurer les capteurs | ✓ | — | — | — |
| `modeles.lire_predictions` | Consulter les prédictions IA | ✓ | ✓ | ✓ | ✓ |
| `modeles.entrainer` | Entraîner les modèles | ✓ | — | — | ✓ |
| `modeles.exporter` | Exporter les modèles | ✓ | — | — | ✓ |
| `modeles.supprimer` | Supprimer les modèles | ✓ | — | — | — |
| `maintenance.lire` | Historique maintenance | ✓ | ✓ | ✓ | — |
| `maintenance.planifier` | Planifier une intervention | ✓ | ✓ | ✓ | — |
| `maintenance.valider` | Valider une intervention | ✓ | ✓ | — | — |
| `alertes.lire` | Voir les alertes actives | ✓ | ✓ | ✓ | — |
| `alertes.acquitter` | Acquitter une alerte | ✓ | ✓ | ✓ | — |
| `alertes.configurer` | Configurer les seuils | ✓ | ✓ | — | — |
| `rapports.lire` | Consulter les rapports | ✓ | ✓ | ✓ | ✓ |
| `rapports.exporter` | Exporter les rapports | ✓ | ✓ | — | ✓ |
| `rapports.creer` | Créer des rapports | ✓ | — | — | ✓ |
| `admin.utilisateurs` | Gérer les utilisateurs | ✓ | — | — | — |
| `admin.roles` | Modifier les rôles | ✓ | — | — | — |
| `admin.audit_logs` | Journal d'audit | ✓ | — | — | — |
| `admin.systeme` | Paramètres système | ✓ | — | — | — |
| `api.requetes_limitees` | API standard (rate limited) | ✓ | ✓ | ✓ | ✓ |
| `api.requetes_illimitees` | API interne (sans limite) | ✓ | — | — | — |

---

## 🗺️ Pages de l'application

| URL | Description | Accès |
|---|---|---|
| `/` | Page de login | Public |
| `/login` | Traitement du login | Public |
| `/mfa` | Saisie du code TOTP | Après login |
| `/dashboard` | Tableau de bord personnel | Tous rôles |
| `/matrice` | Matrice des droits complète | Tous rôles |
| `/demo_acces` | Test de permissions en direct | Tous rôles |
| `/api/predictions` | API prédictions IA | `modeles.lire_predictions` |
| `/admin/users` | Gestion des utilisateurs | `admin.utilisateurs` |
| `/admin/audit` | Journal d'audit | `admin.audit_logs` |
| `/get_totp/<user>` | Code TOTP actuel (démo) | Public |

---

## 🛡️ Choix de sécurité

| Mécanisme | Implémentation |
|---|---|
| Hachage des mots de passe | PBKDF2-SHA256, 600 000 itérations, sel aléatoire 32 bytes |
| Tokens de session | JWT HS256, expiration 15 minutes, révocation par JTI |
| MFA | TOTP RFC 6238 (SHA-1, fenêtre ±1 période = 90s de tolérance) |
| Anti-brute force | Verrouillage 5 min après 5 échecs par compte |
| Transport | SSL/TLS via certificat RSA 4096 bits |
| Audit | Journal en mémoire horodaté (IP + utilisateur + permission + résultat) |

---

## ⚠️ Notes importantes

- Ce projet est une **démonstration pédagogique**. En production, il faudrait remplacer le stockage en mémoire par une vraie base de données, utiliser un certificat Let's Encrypt, et désactiver `debug=True`.
- La route `/get_totp/<username>` est uniquement présente pour faciliter les tests — elle doit être supprimée en production.
- Les clés `cert.pem` et `key.pem` sont dans `.gitignore` — chaque utilisateur doit les générer localement.

---

## 📄 Licence

Projet académique — BMI Industrie / AI4BMI · 2026
