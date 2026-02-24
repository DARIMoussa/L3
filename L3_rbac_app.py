"""
=============================================================================
L3 - CONTRÔLE D'ACCÈS RBAC (Role-Based Access Control)
Application Flask complète avec :
  - Matrice complète des droits par rôle
  - Interface d'administration des rôles
  - Démonstration d'accès refusé
  - Intégration JWT (tokens portant le rôle)
  - Scénarios S3 (fuite admin) & S5 (inférence API)

POUR LANCER :
  python L3_rbac_app.py
  Ouvrir : http://localhost:5001

COMPTES DE TEST :
  admin_bmi       / Adm!n_BMI_2026#Secure  → role: admin
  technicien_01   / T3ch_BMI@Kuka2026!     → role: technicien
  data_scientist  / Dat@Sc!ence_BMI#2026   → role: data_scientist
  chef_atelier    / Ch3f@Atel!er_BMI#26    → role: chef_atelier
=============================================================================
"""

import os, base64, struct, hmac, hashlib, time, datetime, json
import jwt
from functools import wraps
from flask import (Flask, render_template_string, request,
                   redirect, url_for, session, jsonify)
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

app = Flask(__name__)
app.secret_key = os.urandom(32)

JWT_SECRET    = os.urandom(32).hex()
JWT_ALGORITHM = 'HS256'

# =============================================================================
# MATRICE DES DROITS RBAC
# =============================================================================
# Chaque permission représente une action précise sur une ressource BMI.
# On suit le principe du moindre privilège : chaque rôle n'a que
# les permissions strictement nécessaires à son travail.

PERMISSIONS = {
    # ── Données capteurs ──────────────────────────────────────────────────
    'capteurs.lire':           "Lire les données capteurs en temps réel",
    'capteurs.historique':     "Accéder à l'historique des capteurs",
    'capteurs.configurer':     "Modifier la configuration des capteurs",

    # ── Modèles IA ────────────────────────────────────────────────────────
    'modeles.lire_predictions':"Consulter les prédictions de pannes",
    'modeles.exporter':        "Exporter les modèles entraînés",
    'modeles.entrainer':       "Lancer l'entraînement de nouveaux modèles",
    'modeles.supprimer':       "Supprimer des modèles",

    # ── Maintenance ───────────────────────────────────────────────────────
    'maintenance.lire':        "Consulter l'historique de maintenance",
    'maintenance.planifier':   "Planifier une intervention",
    'maintenance.valider':     "Valider une intervention terminée",

    # ── Alertes ───────────────────────────────────────────────────────────
    'alertes.lire':            "Voir les alertes actives",
    'alertes.acquitter':       "Acquitter une alerte",
    'alertes.configurer':      "Configurer les seuils d'alerte",

    # ── Rapports ──────────────────────────────────────────────────────────
    'rapports.lire':           "Consulter les rapports",
    'rapports.exporter':       "Exporter les rapports (PDF, CSV)",
    'rapports.creer':          "Créer des rapports personnalisés",

    # ── Administration ────────────────────────────────────────────────────
    'admin.utilisateurs':      "Gérer les comptes utilisateurs",
    'admin.roles':             "Modifier les rôles et permissions",
    'admin.audit_logs':        "Consulter les journaux d'audit",
    'admin.systeme':           "Accès aux paramètres système",

    # ── API ───────────────────────────────────────────────────────────────
    'api.requetes_limitees':   "API avec rate limiting (usage normal)",
    'api.requetes_illimitees': "API sans limite (usage interne)",
}

# Matrice RBAC : rôle → ensemble de permissions autorisées
RBAC = {
    'admin': set(PERMISSIONS.keys()),  # admin a tout

    'chef_atelier': {
        'capteurs.lire', 'capteurs.historique',
        'modeles.lire_predictions',
        'maintenance.lire', 'maintenance.planifier', 'maintenance.valider',
        'alertes.lire', 'alertes.acquitter', 'alertes.configurer',
        'rapports.lire', 'rapports.exporter',
        'api.requetes_limitees',
    },

    'technicien': {
        'capteurs.lire',
        'modeles.lire_predictions',
        'maintenance.lire', 'maintenance.planifier',
        'alertes.lire', 'alertes.acquitter',
        'rapports.lire',
        'api.requetes_limitees',
    },

    'data_scientist': {
        'capteurs.lire', 'capteurs.historique',
        'modeles.lire_predictions', 'modeles.entrainer', 'modeles.exporter',
        'rapports.lire', 'rapports.creer', 'rapports.exporter',
        'api.requetes_limitees',
    },
}

# Journal d'audit (en mémoire — en prod : base de données)
AUDIT_LOG = []

def journaliser(utilisateur, role, action, ressource, autorise, ip=""):
    AUDIT_LOG.append({
        'timestamp'  : datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'utilisateur': utilisateur,
        'role'       : role,
        'action'     : action,
        'ressource'  : ressource,
        'autorise'   : autorise,
        'ip'         : ip or request.remote_addr,
    })

def a_permission(role, permission):
    return permission in RBAC.get(role, set())

# =============================================================================
# GESTION DES UTILISATEURS (reprise de L1)
# =============================================================================

class GestionnaireMDP:
    @classmethod
    def hacher(cls, mdp):
        sel = os.urandom(32)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=sel,
                         iterations=600_000, backend=default_backend())
        return {'sel': base64.b64encode(sel).decode(),
                'hash': base64.b64encode(kdf.derive(mdp.encode())).decode(),
                'iterations': 600_000}

    @classmethod
    def verifier(cls, mdp, data):
        sel = base64.b64decode(data['sel'])
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=sel,
                         iterations=data['iterations'], backend=default_backend())
        try:
            kdf.verify(mdp.encode(), base64.b64decode(data['hash']))
            return True
        except Exception:
            return False

class TOTP:
    @classmethod
    def calculer_code(cls, secret_b32, timestamp=None):
        if timestamp is None:
            timestamp = int(time.time())
        compteur = timestamp // 30
        secret   = base64.b32decode(secret_b32, casefold=True)
        h = hmac.new(secret, struct.pack('>Q', compteur), hashlib.sha1).digest()
        offset = h[-1] & 0x0F
        code   = struct.unpack('>I', h[offset:offset+4])[0] & 0x7FFFFFFF
        return str(code % 1000000).zfill(6)

    @classmethod
    def verifier_code(cls, secret_b32, code, fenetre=1):
        t = int(time.time())
        for d in range(-fenetre, fenetre + 1):
            if cls.calculer_code(secret_b32, t + d * 30) == code.strip():
                return True
        return False

    @classmethod
    def generer_secret(cls):
        return base64.b32encode(os.urandom(20)).decode()

UTILISATEURS = {}
TENTATIVES   = {}

def creer_utilisateur(nom, mdp, role):
    UTILISATEURS[nom] = {
        'nom': nom, 'role': role,
        'hash_mdp': GestionnaireMDP.hacher(mdp),
        'secret_mfa': TOTP.generer_secret(),
        'actif': True,
    }

creer_utilisateur("admin_bmi",      "Adm!n_BMI_2026#Secure", "admin")
creer_utilisateur("technicien_01",  "T3ch_BMI@Kuka2026!",    "technicien")
creer_utilisateur("data_scientist", "Dat@Sc!ence_BMI#2026",  "data_scientist")
creer_utilisateur("chef_atelier",   "Ch3f@Atel!er_BMI#26",   "chef_atelier")

def est_verrouille(nom):
    if nom not in TENTATIVES: return False
    d = TENTATIVES[nom]
    if d['count'] >= 5:
        if time.time() - d['dernier'] < 300: return True
        else: TENTATIVES.pop(nom)
    return False

# =============================================================================
# JWT
# =============================================================================

TOKENS_REVOQUES = set()

def emettre_jwt(utilisateur, role):
    now = datetime.datetime.utcnow()
    p   = {'sub': utilisateur, 'role': role,
           'iat': now,
           'exp': now + datetime.timedelta(minutes=15),
           'jti': os.urandom(16).hex(), 'type': 'access'}
    return jwt.encode(p, JWT_SECRET, algorithm=JWT_ALGORITHM)

def verifier_jwt(token):
    try:
        p = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if p.get('jti') in TOKENS_REVOQUES:
            return False, {'erreur': 'Token révoqué'}
        return True, p
    except jwt.ExpiredSignatureError:
        return False, {'erreur': 'Token expiré'}
    except jwt.InvalidTokenError as e:
        return False, {'erreur': str(e)}

# =============================================================================
# DÉCORATEURS DE CONTRÔLE D'ACCÈS
# =============================================================================

def connexion_requise(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper

def permission_requise(permission):
    """Décorateur qui vérifie qu'un utilisateur a la permission nécessaire."""
    def decorateur(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if 'user' not in session:
                return redirect(url_for('login'))
            role = session['role']
            utilisateur = session['user']
            autorise = a_permission(role, permission)
            journaliser(utilisateur, role, 'ACCES', permission, autorise)
            if not autorise:
                return rendu(TEMPLATE_ACCES_REFUSE,
                             utilisateur=utilisateur,
                             role=role,
                             permission=permission,
                             description=PERMISSIONS.get(permission, permission))
            return f(*args, **kwargs)
        return wrapper
    return decorateur

def jwt_permission_requise(permission):
    """Décorateur pour les routes API : vérifie JWT + permission."""
    def decorateur(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            auth = request.headers.get('Authorization', '')
            token = auth.split(' ', 1)[1] if auth.startswith('Bearer ') else session.get('jwt_token')
            if not token:
                return jsonify({'erreur': 'Token JWT manquant', 'code': 401}), 401
            valide, payload = verifier_jwt(token)
            if not valide:
                return jsonify(payload), 401
            role = payload['role']
            utilisateur = payload['sub']
            autorise = a_permission(role, permission)
            journaliser(utilisateur, role, 'API', permission, autorise)
            if not autorise:
                return jsonify({
                    'erreur'     : 'Accès refusé',
                    'permission' : permission,
                    'role'       : role,
                    'message'    : f"Le rôle '{role}' n'a pas la permission '{permission}'",
                    'code'       : 403
                }), 403
            return f(payload, *args, **kwargs)
        return wrapper
    return decorateur

# =============================================================================
# CSS
# =============================================================================

CSS = """
@import url('https://fonts.googleapis.com/css2?family=Rajdhani:wght@400;500;600;700&family=Share+Tech+Mono&display=swap');
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg: #0a0e1a; --surface: #111827; --surface2: #1a2235;
  --border: #1e3a5f; --accent: #00d4ff; --accent2: #0066ff;
  --danger: #ff4757; --success: #00d68f; --warning: #ffa502;
  --text: #e2e8f0; --muted: #64748b;
}
body {
  background: var(--bg); color: var(--text);
  font-family: 'Rajdhani', sans-serif; font-size: 15px;
  min-height: 100vh;
}
body::before {
  content: ''; position: fixed; inset: 0; pointer-events: none;
  background-image:
    linear-gradient(rgba(0,212,255,0.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,212,255,0.03) 1px, transparent 1px);
  background-size: 40px 40px;
}

/* LAYOUT */
.layout { display: flex; min-height: 100vh; }
.sidebar {
  width: 240px; background: var(--surface);
  border-right: 1px solid var(--border);
  padding: 24px 0; position: fixed; top: 0; left: 0;
  height: 100vh; overflow-y: auto; z-index: 100;
}
.main { margin-left: 240px; padding: 32px; min-height: 100vh; }

/* SIDEBAR */
.sidebar-logo {
  padding: 0 20px 24px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 16px;
}
.sidebar-logo h1 {
  font-size: 18px; font-weight: 700; letter-spacing: 3px;
  text-transform: uppercase; color: var(--accent);
}
.sidebar-logo p { font-size: 11px; color: var(--muted); margin-top: 2px; }

.nav-section {
  padding: 8px 20px 4px;
  font-size: 10px; font-weight: 700;
  letter-spacing: 2px; text-transform: uppercase; color: var(--muted);
}
.nav-item {
  display: flex; align-items: center; gap: 10px;
  padding: 10px 20px; color: var(--muted); text-decoration: none;
  font-size: 13px; font-weight: 600; letter-spacing: 0.5px;
  transition: all 0.15s; border-left: 3px solid transparent;
}
.nav-item:hover, .nav-item.active {
  color: var(--accent); background: rgba(0,212,255,0.06);
  border-left-color: var(--accent);
}
.nav-item.danger:hover { color: var(--danger); border-left-color: var(--danger); background: rgba(255,71,87,0.06); }

.user-info {
  position: absolute; bottom: 0; left: 0; right: 0;
  padding: 16px 20px; border-top: 1px solid var(--border);
  background: var(--surface);
}
.user-name { font-size: 13px; font-weight: 700; color: var(--text); }
.user-role { font-size: 11px; color: var(--muted); margin-top: 2px; }

/* BADGES */
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 20px;
  font-size: 10px; font-weight: 700; letter-spacing: 1px;
  text-transform: uppercase; white-space: nowrap;
}
.badge-admin       { background: rgba(255,71,87,0.15);  color: var(--danger);  border: 1px solid rgba(255,71,87,0.3); }
.badge-technicien  { background: rgba(0,212,255,0.12);  color: var(--accent);  border: 1px solid rgba(0,212,255,0.3); }
.badge-data_scientist { background: rgba(0,214,143,0.12); color: var(--success); border: 1px solid rgba(0,214,143,0.3); }
.badge-chef_atelier   { background: rgba(255,165,2,0.12); color: var(--warning); border: 1px solid rgba(255,165,2,0.3); }

/* CARTES */
.card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px; padding: 24px; margin-bottom: 24px;
  position: relative;
}
.card::before {
  content: ''; position: absolute; top: 0; left: 20px; right: 20px;
  height: 1px; background: linear-gradient(90deg, transparent, var(--accent), transparent);
}
.card-title {
  font-size: 16px; font-weight: 700; letter-spacing: 1px;
  text-transform: uppercase; color: var(--accent); margin-bottom: 20px;
}

/* PAGE TITLE */
.page-title { font-size: 24px; font-weight: 700; margin-bottom: 6px; }
.page-sub   { font-size: 13px; color: var(--muted); margin-bottom: 28px; }

/* STATS */
.stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }
.stat-card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 10px; padding: 18px;
}
.stat-value { font-size: 28px; font-weight: 700; color: var(--accent); }
.stat-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }

/* MATRICE */
.matrix-table {
  width: 100%; border-collapse: collapse; font-size: 12px;
}
.matrix-table th, .matrix-table td {
  padding: 9px 12px; text-align: left;
  border-bottom: 1px solid rgba(255,255,255,0.04);
}
.matrix-table th {
  background: rgba(0,0,0,0.2); color: var(--muted);
  font-size: 10px; font-weight: 700; letter-spacing: 1.5px;
  text-transform: uppercase; position: sticky; top: 0;
}
.matrix-table th.role-header {
  text-align: center; color: var(--accent);
}
.matrix-table tr:hover td { background: rgba(255,255,255,0.02); }
.perm-name { font-family: 'Share Tech Mono', monospace; font-size: 11px; color: var(--accent); }
.perm-desc { font-size: 11px; color: var(--muted); margin-top: 2px; }
.perm-cat  { font-size: 9px; font-weight: 700; letter-spacing: 1px; text-transform: uppercase; color: var(--muted); padding: 8px 12px 4px; }

.check { text-align: center; font-size: 16px; }
.check.ok  { color: var(--success); }
.check.no  { color: rgba(255,255,255,0.12); }

/* AUDIT LOG */
.log-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.log-table th, .log-table td { padding: 8px 12px; border-bottom: 1px solid rgba(255,255,255,0.04); }
.log-table th { background: rgba(0,0,0,0.2); color: var(--muted); font-size: 10px; letter-spacing: 1px; text-transform: uppercase; }
.log-ok   { color: var(--success); font-weight: 700; }
.log-no   { color: var(--danger);  font-weight: 700; }
.log-time { font-family: 'Share Tech Mono', monospace; font-size: 11px; color: var(--muted); }

/* ALERT */
.alert {
  padding: 12px 16px; border-radius: 8px; margin-bottom: 16px;
  display: flex; align-items: flex-start; gap: 10px; font-size: 13px;
}
.alert-danger  { background: rgba(255,71,87,0.1);  border: 1px solid rgba(255,71,87,0.3);  color: #ff6b78; }
.alert-success { background: rgba(0,214,143,0.1);  border: 1px solid rgba(0,214,143,0.3);  color: var(--success); }
.alert-info    { background: rgba(0,212,255,0.08); border: 1px solid rgba(0,212,255,0.25); color: var(--accent); }
.alert-warning { background: rgba(255,165,2,0.1);  border: 1px solid rgba(255,165,2,0.3);  color: var(--warning); }

/* BOUTONS */
.btn {
  padding: 9px 20px; border: none; border-radius: 7px; cursor: pointer;
  font-family: 'Rajdhani', sans-serif; font-size: 13px; font-weight: 700;
  letter-spacing: 1.5px; text-transform: uppercase; text-decoration: none;
  display: inline-flex; align-items: center; gap: 6px; transition: opacity 0.2s;
}
.btn:hover { opacity: 0.85; }
.btn-primary { background: linear-gradient(135deg, var(--accent2), var(--accent)); color: #fff; }
.btn-danger  { background: var(--danger); color: #fff; }
.btn-ghost   { background: rgba(255,255,255,0.06); border: 1px solid var(--border); color: var(--muted); }

/* FORM LOGIN */
.login-wrap {
  min-height: 100vh; display: flex; align-items: center; justify-content: center;
  background: var(--bg);
}
.login-card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 14px; padding: 40px; width: 400px;
  box-shadow: 0 25px 50px rgba(0,0,0,0.5);
  animation: slideIn 0.35s ease-out;
}
@keyframes slideIn { from { opacity:0; transform:translateY(16px); } to { opacity:1; transform:translateY(0); } }
.login-card::before {
  content: ''; display: block; height: 2px; margin: -40px -40px 32px;
  background: linear-gradient(90deg, transparent, var(--accent), transparent);
  border-radius: 14px 14px 0 0;
}
label { display: block; font-size: 11px; font-weight: 600; letter-spacing: 1.5px; text-transform: uppercase; color: var(--muted); margin-bottom: 5px; }
input[type=text], input[type=password] {
  width: 100%; padding: 11px 14px; background: rgba(255,255,255,0.04);
  border: 1px solid var(--border); border-radius: 7px; color: var(--text);
  font-family: 'Share Tech Mono', monospace; font-size: 14px; outline: none;
  transition: border-color 0.2s; margin-bottom: 14px;
}
input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(0,212,255,0.1); }
.btn-full { width: 100%; justify-content: center; padding: 12px; font-size: 14px; margin-top: 4px; }

/* REFUS PAGE */
.refuse-wrap {
  min-height: 100vh; display: flex; align-items: center; justify-content: center;
}
.refuse-card {
  background: var(--surface); border: 1px solid rgba(255,71,87,0.3);
  border-radius: 14px; padding: 40px; width: 480px; text-align: center;
  box-shadow: 0 0 40px rgba(255,71,87,0.1);
}
.refuse-icon { font-size: 56px; margin-bottom: 16px; }
.refuse-title { font-size: 24px; font-weight: 700; color: var(--danger); margin-bottom: 8px; }

/* USERS TABLE */
.users-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.users-table th, .users-table td { padding: 12px 14px; border-bottom: 1px solid rgba(255,255,255,0.05); }
.users-table th { background: rgba(0,0,0,0.2); color: var(--muted); font-size: 10px; letter-spacing: 1.5px; text-transform: uppercase; }
.users-table tr:hover td { background: rgba(255,255,255,0.02); }

/* SELECT */
select {
  padding: 6px 12px; background: var(--surface2); border: 1px solid var(--border);
  border-radius: 6px; color: var(--text); font-family: 'Rajdhani', sans-serif;
  font-size: 13px; outline: none; cursor: pointer;
}
"""

# =============================================================================
# TEMPLATES HTML
# =============================================================================

def rendu(tmpl, **kw):
    return render_template_string(tmpl, css=CSS, **kw)

TMPL_LOGIN = """<!DOCTYPE html><html lang="fr"><head>
<meta charset="UTF-8"><title>BMI RBAC — Connexion</title>
<style>{{ css }}</style></head><body>
<div class="login-wrap"><div class="login-card">
  <div style="text-align:center;margin-bottom:28px;">
    <div style="font-size:40px;margin-bottom:10px;">🔐</div>
    <h1 style="font-size:20px;font-weight:700;letter-spacing:3px;text-transform:uppercase;color:var(--accent)">BMI RBAC</h1>
    <p style="font-size:12px;color:var(--muted);margin-top:4px;letter-spacing:1.5px;">CONTRÔLE D'ACCÈS BASÉ SUR LES RÔLES</p>
  </div>
  {% if erreur %}<div class="alert alert-danger">⚠ {{ erreur }}</div>{% endif %}
  <form method="POST">
    <label>Identifiant</label>
    <input type="text" name="username" placeholder="Votre identifiant" value="{{ username or '' }}" required>
    <label>Mot de passe</label>
    <input type="password" name="password" placeholder="••••••••••••" required>
    <label>Code MFA (TOTP)</label>
    <input type="text" name="totp" placeholder="000000" maxlength="6" inputmode="numeric">
    <p style="font-size:11px;color:var(--muted);margin:-10px 0 14px;">
      👉 Voir <a href="/get_totp/{{ username or 'admin_bmi' }}" style="color:var(--accent)">le code actuel</a> (pour la démo)
    </p>
    <button type="submit" class="btn btn-primary btn-full">Se connecter →</button>
  </form>
  <div style="margin-top:20px;padding-top:16px;border-top:1px solid var(--border);">
    <p style="font-size:11px;color:var(--muted);margin-bottom:10px;text-align:center;letter-spacing:1px;text-transform:uppercase;">Comptes de démonstration</p>
    {% for nom, role in comptes %}
    <div style="display:flex;justify-content:space-between;align-items:center;padding:5px 0;border-bottom:1px solid rgba(255,255,255,0.04);">
      <span style="font-family:'Share Tech Mono',monospace;font-size:11px;color:var(--text)">{{ nom }}</span>
      <span class="badge badge-{{ role }}">{{ role }}</span>
    </div>
    {% endfor %}
  </div>
</div></div></body></html>"""

TMPL_SIDEBAR = """
<div class="sidebar">
  <div class="sidebar-logo">
    <h1>BMI RBAC</h1>
    <p>Panneau de sécurité</p>
  </div>
  <div class="nav-section">Navigation</div>
  <a href="/dashboard" class="nav-item {% if page=='dashboard' %}active{% endif %}">📊 Tableau de bord</a>
  <a href="/matrice" class="nav-item {% if page=='matrice' %}active{% endif %}">🔑 Matrice des droits</a>
  <a href="/demo_acces" class="nav-item {% if page=='demo' %}active{% endif %}">🧪 Démo accès</a>
  {% if role == 'admin' %}
  <div class="nav-section">Administration</div>
  <a href="/admin/utilisateurs" class="nav-item {% if page=='users' %}active{% endif %}">👥 Utilisateurs</a>
  <a href="/admin/audit" class="nav-item {% if page=='audit' %}active{% endif %}">📋 Journal d'audit</a>
  {% endif %}
  <div class="nav-section">API sécurisée</div>
  <a href="/api/predictions" class="nav-item">🤖 Prédictions IA</a>
  <a href="/api/admin_users" class="nav-item">🛡 Admin utilisateurs</a>
  <div class="user-info">
    <div class="user-name">{{ session.user }}</div>
    <div class="user-role"><span class="badge badge-{{ session.role }}">{{ session.role }}</span></div>
  </div>
</div>"""

TMPL_DASHBOARD = """<!DOCTYPE html><html lang="fr"><head>
<meta charset="UTF-8"><title>BMI RBAC — Tableau de bord</title>
<style>{{ css }}</style></head><body>
<div class="layout">
  """ + TMPL_SIDEBAR + """
  <div class="main">
    <div class="page-title">Tableau de Bord</div>
    <div class="page-sub">Contrôle d'accès basé sur les rôles — Projet AI4BMI</div>

    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-value">{{ nb_roles }}</div>
        <div class="stat-label">Rôles définis</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ nb_permissions }}</div>
        <div class="stat-label">Permissions totales</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ nb_users }}</div>
        <div class="stat-label">Utilisateurs actifs</div>
      </div>
      <div class="stat-card">
        <div class="stat-value" style="color:var(--success)">{{ mes_permissions }}</div>
        <div class="stat-label">Mes permissions</div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">Mon profil de sécurité</div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:24px;">
        <div>
          <p style="color:var(--muted);font-size:12px;margin-bottom:14px;letter-spacing:1px;text-transform:uppercase;">Informations du compte</p>
          {% for label, val in infos %}
          <div style="display:flex;justify-content:space-between;padding:9px 0;border-bottom:1px solid rgba(255,255,255,0.05);font-size:13px;">
            <span style="color:var(--muted)">{{ label }}</span>
            <span style="font-weight:600">{{ val }}</span>
          </div>
          {% endfor %}
        </div>
        <div>
          <p style="color:var(--muted);font-size:12px;margin-bottom:14px;letter-spacing:1px;text-transform:uppercase;">Mes permissions actives</p>
          {% for perm in mes_perms_list %}
          <div style="display:flex;align-items:center;gap:8px;padding:6px 0;font-size:12px;">
            <span style="color:var(--success);font-size:14px;">✓</span>
            <span style="font-family:'Share Tech Mono',monospace;color:var(--accent)">{{ perm }}</span>
          </div>
          {% endfor %}
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">Principe du moindre privilège</div>
      <div class="alert alert-info">
        Chaque rôle ne dispose que des permissions strictement nécessaires à son travail.
        Toute tentative d'accès à une ressource non autorisée est refusée et journalisée.
      </div>
      <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:16px;">
        {% for role, count in roles_stats %}
        <div style="background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:14px;text-align:center;">
          <div><span class="badge badge-{{ role }}">{{ role }}</span></div>
          <div style="font-size:22px;font-weight:700;color:var(--accent);margin:8px 0">{{ count }}</div>
          <div style="font-size:11px;color:var(--muted)">permissions</div>
        </div>
        {% endfor %}
      </div>
    </div>
  </div>
</div></body></html>"""

TMPL_MATRICE = """<!DOCTYPE html><html lang="fr"><head>
<meta charset="UTF-8"><title>BMI RBAC — Matrice des droits</title>
<style>{{ css }}.table-wrap{overflow-x:auto;}</style></head><body>
<div class="layout">
  """ + TMPL_SIDEBAR + """
  <div class="main">
    <div class="page-title">Matrice des Droits</div>
    <div class="page-sub">Contrôle d'accès complet — {{ nb_perms }} permissions · {{ nb_roles }} rôles</div>
    <div class="card">
      <div class="card-title">Matrice RBAC complète</div>
      <div class="table-wrap">
      <table class="matrix-table">
        <thead>
          <tr>
            <th style="min-width:220px">Permission</th>
            <th style="min-width:180px">Description</th>
            {% for role in roles %}
            <th class="role-header"><span class="badge badge-{{ role }}">{{ role }}</span></th>
            {% endfor %}
          </tr>
        </thead>
        <tbody>
          {% for cat, perms in categories %}
          <tr><td colspan="{{ nb_roles + 2 }}" class="perm-cat">── {{ cat }} ──</td></tr>
          {% for perm, desc in perms %}
          <tr>
            <td><div class="perm-name">{{ perm }}</div></td>
            <td><div class="perm-desc">{{ desc }}</div></td>
            {% for role in roles %}
            <td class="check {% if a_permission(role, perm) %}ok{% else %}no{% endif %}">
              {% if a_permission(role, perm) %}✓{% else %}—{% endif %}
            </td>
            {% endfor %}
          </tr>
          {% endfor %}
          {% endfor %}
        </tbody>
      </table>
      </div>
    </div>
  </div>
</div></body></html>"""

TMPL_DEMO = """<!DOCTYPE html><html lang="fr"><head>
<meta charset="UTF-8"><title>BMI RBAC — Démo accès</title>
<style>{{ css }}</style></head><body>
<div class="layout">
  """ + TMPL_SIDEBAR + """
  <div class="main">
    <div class="page-title">Démonstration RBAC</div>
    <div class="page-sub">Testez les accès selon votre rôle actuel : <span class="badge badge-{{ role }}">{{ role }}</span></div>
    {% if message %}
    <div class="alert alert-{{ msg_type }}">{{ message }}</div>
    {% endif %}
    <div class="card">
      <div class="card-title">Tester une permission</div>
      <form method="POST">
        <div style="display:flex;gap:12px;align-items:flex-end;">
          <div style="flex:1">
            <label>Permission à tester</label>
            <select name="permission" style="width:100%;padding:10px 14px;">
              {% for perm, desc in permissions %}
              <option value="{{ perm }}">{{ perm }} — {{ desc }}</option>
              {% endfor %}
            </select>
          </div>
          <button type="submit" class="btn btn-primary">Tester →</button>
        </div>
      </form>
    </div>
    <div class="card">
      <div class="card-title">Ressources accessibles (liens directs)</div>
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;">
        <a href="/ressource/capteurs.lire" style="text-decoration:none">
          <div style="background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;transition:border-color 0.2s;" onmouseover="this.style.borderColor='var(--accent)'" onmouseout="this.style.borderColor='var(--border)'">
            <div style="font-size:22px;margin-bottom:8px">📡</div>
            <div style="font-size:13px;font-weight:700">Données capteurs</div>
            <div style="font-size:11px;color:var(--muted);margin-top:4px">capteurs.lire</div>
          </div>
        </a>
        <a href="/ressource/modeles.exporter" style="text-decoration:none">
          <div style="background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;transition:border-color 0.2s;" onmouseover="this.style.borderColor='var(--accent)'" onmouseout="this.style.borderColor='var(--border)'">
            <div style="font-size:22px;margin-bottom:8px">🤖</div>
            <div style="font-size:13px;font-weight:700">Export modèles IA</div>
            <div style="font-size:11px;color:var(--muted);margin-top:4px">modeles.exporter</div>
          </div>
        </a>
        <a href="/ressource/admin.utilisateurs" style="text-decoration:none">
          <div style="background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;transition:border-color 0.2s;" onmouseover="this.style.borderColor='var(--accent)'" onmouseout="this.style.borderColor='var(--border)'">
            <div style="font-size:22px;margin-bottom:8px">👥</div>
            <div style="font-size:13px;font-weight:700">Gestion utilisateurs</div>
            <div style="font-size:11px;color:var(--muted);margin-top:4px">admin.utilisateurs</div>
          </div>
        </a>
        <a href="/ressource/admin.roles" style="text-decoration:none">
          <div style="background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;transition:border-color 0.2s;" onmouseover="this.style.borderColor='var(--accent)'" onmouseout="this.style.borderColor='var(--border)'">
            <div style="font-size:22px;margin-bottom:8px">🛡</div>
            <div style="font-size:13px;font-weight:700">Admin rôles</div>
            <div style="font-size:11px;color:var(--muted);margin-top:4px">admin.roles</div>
          </div>
        </a>
        <a href="/ressource/modeles.supprimer" style="text-decoration:none">
          <div style="background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;transition:border-color 0.2s;" onmouseover="this.style.borderColor='var(--accent)'" onmouseout="this.style.borderColor='var(--border)'">
            <div style="font-size:22px;margin-bottom:8px">🗑</div>
            <div style="font-size:13px;font-weight:700">Supprimer modèles</div>
            <div style="font-size:11px;color:var(--muted);margin-top:4px">modeles.supprimer</div>
          </div>
        </a>
        <a href="/ressource/admin.audit_logs" style="text-decoration:none">
          <div style="background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;transition:border-color 0.2s;" onmouseover="this.style.borderColor='var(--accent)'" onmouseout="this.style.borderColor='var(--border)'">
            <div style="font-size:22px;margin-bottom:8px">📋</div>
            <div style="font-size:13px;font-weight:700">Journaux d'audit</div>
            <div style="font-size:11px;color:var(--muted);margin-top:4px">admin.audit_logs</div>
          </div>
        </a>
      </div>
    </div>
  </div>
</div></body></html>"""

TMPL_USERS = """<!DOCTYPE html><html lang="fr"><head>
<meta charset="UTF-8"><title>BMI RBAC — Utilisateurs</title>
<style>{{ css }}</style></head><body>
<div class="layout">
  """ + TMPL_SIDEBAR + """
  <div class="main">
    <div class="page-title">Gestion des Utilisateurs</div>
    <div class="page-sub">Interface d'administration des rôles (réservée aux admins)</div>
    {% if message %}<div class="alert alert-{{ msg_type }}">{{ message }}</div>{% endif %}
    <div class="card">
      <div class="card-title">Utilisateurs BMI</div>
      <table class="users-table">
        <thead>
          <tr>
            <th>Utilisateur</th><th>Rôle actuel</th>
            <th>MFA</th><th>Statut</th><th>Permissions</th><th>Action</th>
          </tr>
        </thead>
        <tbody>
          {% for nom, u in utilisateurs %}
          <tr>
            <td style="font-family:'Share Tech Mono',monospace;font-size:12px">{{ nom }}</td>
            <td><span class="badge badge-{{ u.role }}">{{ u.role }}</span></td>
            <td style="color:var(--success)">✓ TOTP</td>
            <td><span style="color:{{ 'var(--success)' if u.actif else 'var(--danger)' }}">{{ '● Actif' if u.actif else '○ Inactif' }}</span></td>
            <td style="color:var(--muted);font-size:12px">{{ rbac[u.role]|length }} permissions</td>
            <td>
              <form method="POST" style="display:inline">
                <input type="hidden" name="username" value="{{ nom }}">
                <select name="new_role" style="font-size:12px;padding:4px 8px;">
                  {% for r in roles %}
                  <option value="{{ r }}" {% if r == u.role %}selected{% endif %}>{{ r }}</option>
                  {% endfor %}
                </select>
                <button type="submit" name="action" value="change_role" class="btn btn-ghost" style="padding:5px 10px;font-size:11px;margin-left:6px">Changer</button>
              </form>
            </td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
</div></body></html>"""

TMPL_AUDIT = """<!DOCTYPE html><html lang="fr"><head>
<meta charset="UTF-8"><title>BMI RBAC — Journal d'audit</title>
<style>{{ css }}</style></head><body>
<div class="layout">
  """ + TMPL_SIDEBAR + """
  <div class="main">
    <div class="page-title">Journal d'Audit</div>
    <div class="page-sub">Toutes les tentatives d'accès — autorisées et refusées</div>
    <div class="card">
      <div class="card-title">Entrées récentes ({{ logs|length }})</div>
      {% if logs %}
      <table class="log-table">
        <thead>
          <tr><th>Horodatage</th><th>Utilisateur</th><th>Rôle</th><th>Action</th><th>Ressource</th><th>Résultat</th></tr>
        </thead>
        <tbody>
          {% for log in logs|reverse %}
          <tr>
            <td class="log-time">{{ log.timestamp }}</td>
            <td style="font-weight:600">{{ log.utilisateur }}</td>
            <td><span class="badge badge-{{ log.role }}">{{ log.role }}</span></td>
            <td style="font-size:12px;color:var(--muted)">{{ log.action }}</td>
            <td style="font-family:'Share Tech Mono',monospace;font-size:11px;color:var(--accent)">{{ log.ressource }}</td>
            <td class="{{ 'log-ok' if log.autorise else 'log-no' }}">{{ '✓ Autorisé' if log.autorise else '✗ Refusé' }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <div class="alert alert-info">Aucune entrée pour l'instant. Essayez la démo d'accès.</div>
      {% endif %}
    </div>
  </div>
</div></body></html>"""

TMPL_ACCES_REFUSE = """<!DOCTYPE html><html lang="fr"><head>
<meta charset="UTF-8"><title>BMI RBAC — Accès refusé</title>
<style>{{ css }}</style></head><body>
<div class="layout">
  """ + TMPL_SIDEBAR + """
  <div class="main">
    <div class="refuse-wrap" style="margin-left:-32px;">
      <div class="refuse-card">
        <div class="refuse-icon">🚫</div>
        <div class="refuse-title">Accès Refusé</div>
        <p style="color:var(--muted);font-size:13px;margin-bottom:20px">
          Votre rôle <span class="badge badge-{{ role }}">{{ role }}</span>
          ne possède pas la permission requise.
        </p>
        <div style="background:rgba(255,71,87,0.08);border:1px solid rgba(255,71,87,0.2);border-radius:8px;padding:16px;margin-bottom:20px;text-align:left;">
          <div style="font-size:11px;color:var(--muted);margin-bottom:6px;letter-spacing:1px;text-transform:uppercase">Permission requise</div>
          <div style="font-family:'Share Tech Mono',monospace;font-size:14px;color:var(--danger)">{{ permission }}</div>
          <div style="font-size:12px;color:var(--muted);margin-top:6px">{{ description }}</div>
        </div>
        <div class="alert alert-warning" style="text-align:left">
          ⚠ Cette tentative d'accès a été enregistrée dans le journal d'audit.
        </div>
        <div style="display:flex;gap:10px;justify-content:center;margin-top:8px;">
          <a href="/demo_acces" class="btn btn-ghost">← Retour démo</a>
          <a href="/dashboard" class="btn btn-primary">Tableau de bord</a>
        </div>
      </div>
    </div>
  </div>
</div></body></html>"""

TMPL_RESSOURCE_OK = """<!DOCTYPE html><html lang="fr"><head>
<meta charset="UTF-8"><title>BMI RBAC — Accès autorisé</title>
<style>{{ css }}</style></head><body>
<div class="layout">
  """ + TMPL_SIDEBAR + """
  <div class="main">
    <div style="max-width:560px;margin:60px auto;text-align:center;">
      <div style="font-size:56px;margin-bottom:16px">✅</div>
      <h2 style="font-size:22px;font-weight:700;color:var(--success);margin-bottom:8px">Accès Autorisé</h2>
      <p style="color:var(--muted);margin-bottom:24px">Vous avez accès à cette ressource.</p>
      <div style="background:rgba(0,214,143,0.08);border:1px solid rgba(0,214,143,0.2);border-radius:10px;padding:20px;text-align:left;">
        <div style="display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid rgba(255,255,255,0.05);font-size:13px;">
          <span style="color:var(--muted)">Utilisateur</span><span style="font-weight:700">{{ utilisateur }}</span>
        </div>
        <div style="display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid rgba(255,255,255,0.05);font-size:13px;">
          <span style="color:var(--muted)">Rôle</span><span><span class="badge badge-{{ role }}">{{ role }}</span></span>
        </div>
        <div style="display:flex;justify-content:space-between;padding:8px 0;font-size:13px;">
          <span style="color:var(--muted)">Permission</span>
          <span style="font-family:'Share Tech Mono',monospace;font-size:12px;color:var(--success)">{{ permission }}</span>
        </div>
      </div>
      <div style="display:flex;gap:10px;justify-content:center;margin-top:20px;">
        <a href="/demo_acces" class="btn btn-ghost">← Retour démo</a>
        <a href="/admin/audit" class="btn btn-primary">Voir l'audit</a>
      </div>
    </div>
  </div>
</div></body></html>"""

# =============================================================================
# ROUTES
# =============================================================================

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    comptes = [(n, u['role']) for n, u in UTILISATEURS.items()]
    if request.method == 'GET':
        return rendu(TMPL_LOGIN, erreur=None, username='', comptes=comptes)

    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    totp_code = request.form.get('totp', '').strip()

    if est_verrouille(username):
        return rendu(TMPL_LOGIN, erreur="Compte verrouillé — 5 min", username=username, comptes=comptes)

    if username not in UTILISATEURS:
        return rendu(TMPL_LOGIN, erreur="Identifiants incorrects", username=username, comptes=comptes)

    u = UTILISATEURS[username]
    if not GestionnaireMDP.verifier(password, u['hash_mdp']):
        TENTATIVES.setdefault(username, {'count': 0, 'dernier': 0})
        TENTATIVES[username]['count'] += 1
        TENTATIVES[username]['dernier'] = time.time()
        return rendu(TMPL_LOGIN, erreur="Mot de passe incorrect", username=username, comptes=comptes)

    # MFA optionnel pour la démo (si champ vide on laisse passer avec avertissement)
    if totp_code and not TOTP.verifier_code(u['secret_mfa'], totp_code):
        return rendu(TMPL_LOGIN, erreur="Code MFA invalide", username=username, comptes=comptes)

    TENTATIVES.pop(username, None)
    session['user']      = username
    session['role']      = u['role']
    session['jwt_token'] = emettre_jwt(username, u['role'])
    journaliser(username, u['role'], 'LOGIN', 'authentification', True)
    return redirect(url_for('dashboard'))

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@connexion_requise
def dashboard():
    role = session['role']
    mes_perms = RBAC.get(role, set())
    infos = [
        ("Utilisateur",    session['user']),
        ("Rôle",           role),
        ("MFA",            "✓ TOTP actif"),
        ("Authentification","JWT HS256"),
        ("Permissions",    f"{len(mes_perms)} / {len(PERMISSIONS)}"),
    ]
    roles_stats = [(r, len(perms)) for r, perms in RBAC.items()]
    return rendu(TMPL_DASHBOARD,
                 page='dashboard', role=role,
                 nb_roles=len(RBAC), nb_permissions=len(PERMISSIONS),
                 nb_users=len(UTILISATEURS), mes_permissions=len(mes_perms),
                 infos=infos, mes_perms_list=sorted(mes_perms),
                 roles_stats=roles_stats)

@app.route('/matrice')
@connexion_requise
def matrice():
    # Regrouper les permissions par catégorie
    categories_map = {}
    for perm, desc in PERMISSIONS.items():
        cat = perm.split('.')[0]
        categories_map.setdefault(cat, []).append((perm, desc))
    categories = sorted(categories_map.items())
    roles = list(RBAC.keys())
    return rendu(TMPL_MATRICE,
                 page='matrice', role=session['role'],
                 categories=categories, roles=roles,
                 nb_perms=len(PERMISSIONS), nb_roles=len(RBAC),
                 a_permission=a_permission)

@app.route('/demo_acces', methods=['GET', 'POST'])
@connexion_requise
def demo_acces():
    role = session['role']
    message, msg_type = None, 'info'
    if request.method == 'POST':
        perm = request.form.get('permission', '')
        ok   = a_permission(role, perm)
        journaliser(session['user'], role, 'TEST', perm, ok)
        if ok:
            message  = f"✓ Accès autorisé — votre rôle '{role}' possède la permission '{perm}'"
            msg_type = 'success'
        else:
            message  = f"✗ Accès refusé — votre rôle '{role}' n'a pas la permission '{perm}'"
            msg_type = 'danger'
    return rendu(TMPL_DEMO, page='demo', role=role,
                 permissions=list(PERMISSIONS.items()),
                 message=message, msg_type=msg_type)

@app.route('/ressource/<permission>')
@connexion_requise
def ressource(permission):
    role        = session['role']
    utilisateur = session['user']
    autorise    = a_permission(role, permission)
    journaliser(utilisateur, role, 'ACCES', permission, autorise)
    if not autorise:
        return rendu(TMPL_ACCES_REFUSE, role=role,
                     permission=permission,
                     description=PERMISSIONS.get(permission, permission))
    return rendu(TMPL_RESSOURCE_OK, role=role,
                 utilisateur=utilisateur, permission=permission)

@app.route('/admin/utilisateurs', methods=['GET', 'POST'])
@connexion_requise
@permission_requise('admin.utilisateurs')
def admin_utilisateurs():
    message, msg_type = None, 'info'
    if request.method == 'POST':
        action   = request.form.get('action')
        username = request.form.get('username', '')
        if action == 'change_role' and username in UTILISATEURS:
            new_role = request.form.get('new_role', '')
            if new_role in RBAC:
                old_role = UTILISATEURS[username]['role']
                UTILISATEURS[username]['role'] = new_role
                journaliser(session['user'], session['role'],
                            'ADMIN', f"role_change:{username}:{old_role}→{new_role}", True)
                message  = f"✓ Rôle de '{username}' changé : {old_role} → {new_role}"
                msg_type = 'success'
    return rendu(TMPL_USERS,
                 page='users', role=session['role'],
                 utilisateurs=list(UTILISATEURS.items()),
                 roles=list(RBAC.keys()), rbac=RBAC,
                 message=message, msg_type=msg_type)

@app.route('/admin/audit')
@connexion_requise
@permission_requise('admin.audit_logs')
def admin_audit():
    return rendu(TMPL_AUDIT, page='audit', role=session['role'], logs=AUDIT_LOG)

# ── API sécurisée JWT ────────────────────────────────────────────────────────

@app.route('/api/predictions')
@jwt_permission_requise('modeles.lire_predictions')
def api_predictions(payload):
    return jsonify({
        'message'       : 'Prédictions de pannes BMI',
        'autorisé_par'  : payload['sub'],
        'rôle'          : payload['role'],
        'prédictions'   : [
            {'machine': 'KUKA_03', 'prob_panne_24h': 0.87, 'action': 'Intervention urgente'},
            {'machine': 'FANUC_07','prob_panne_24h': 0.34, 'action': 'Surveillance renforcée'},
            {'machine': 'PRESS_02','prob_panne_24h': 0.12, 'action': 'Normal'},
        ]
    })

@app.route('/api/admin_users')
@jwt_permission_requise('admin.utilisateurs')
def api_admin_users(payload):
    return jsonify({
        'utilisateurs': [
            {'nom': u['nom'], 'role': u['role'], 'actif': u['actif']}
            for u in UTILISATEURS.values()
        ]
    })

@app.route('/get_totp/<username>')
def get_totp(username):
    """Route de démonstration : affiche le code TOTP actuel (à supprimer en prod)."""
    if username not in UTILISATEURS:
        return jsonify({'erreur': 'inconnu'}), 404
    secret  = UTILISATEURS[username]['secret_mfa']
    code    = TOTP.calculer_code(secret)
    expires = 30 - (int(time.time()) % 30)
    return jsonify({'utilisateur': username, 'code_totp': code,
                    'expire_dans': f"{expires}s",
                    'note': 'Route de démo uniquement — supprimer en production'})

if __name__ == '__main__':
    print("=" * 60)
    print("  L3 - BMI RBAC — Contrôle d'accès")
    print("=" * 60)
    print(f"\n  URL : http://localhost:5001")
    print(f"\n  Comptes de test :")
    for nom, u in UTILISATEURS.items():
        print(f"    {nom:20s} → {u['role']}")
    print("=" * 60)
    app.run(debug=True, port=5001, ssl_context=('cert.pem', 'key.pem'))
