[![en](https://img.shields.io/badge/lang-en-red.svg)](README.md)
[![fr](https://img.shields.io/badge/lang-fr-blue.svg)](README.fr.md)

# Claude Code Hook Validator

Script de validation des commandes shell pour Claude Code, sous forme de hook `PreToolUse`.
Il intercepte chaque commande Bash avant exécution et bloque celles jugées dangereuses (exit code 2).

---

## Installation dans Claude Code

### 1. Copier le script

Copie `validate-command-improved.js` dans un emplacement permanent, par exemple :

```bash
mkdir -p ~/.claude/hooks
cp validate-command-improved.js ~/.claude/hooks/
chmod +x ~/.claude/hooks/validate-command-improved.js
```

### 2. Configurer le hook

Édite (ou crée) le fichier `~/.claude/settings.json` pour ajouter le hook `PreToolUse` :

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "node ~/.claude/hooks/validate-command-improved.js"
          }
        ]
      }
    ]
  }
}
```

Le hook reçoit automatiquement le JSON de la commande sur stdin et doit retourner :
- **exit 0** : commande autorisée
- **exit 2** : commande bloquée

### 3. Vérifier que ça fonctionne

```bash
# Doit afficher "Command validation passed"
echo '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | node ~/.claude/hooks/validate-command-improved.js

# Doit afficher "Command BLOCKED"
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | node ~/.claude/hooks/validate-command-improved.js
```

### 4. Variables d'environnement (optionnel)

Tu peux activer le mode verbose ou dry-run en exportant ces variables avant de lancer Claude Code :

```bash
export CLAUDE_HOOK_VERBOSE=true    # Affiche les détails dans stderr
export CLAUDE_HOOK_DRY_RUN=true    # Log sans bloquer (pour tester)
```

Les événements de sécurité sont logués dans `~/.claude/security.log`.

---

## Tester le script (Docker)

Environnement Docker pour valider le script avant déploiement.

### Structure des fichiers

```
.
├── docker-compose.yml          # Configuration Docker
├── Dockerfile                  # Image avec Node.js
├── validate-command-improved.js # Script de validation (à tester)
├── test-validation.js          # Suite de tests
└── README.md                   # Cette documentation
```

---

## 🚀 Utilisation rapide

### Lancer tous les tests

```bash
docker compose up test --build
```

### Lancer en mode verbose

```bash
VERBOSE=true docker compose up test --build
```

---

## 📋 Commandes disponibles

### 1. Exécuter la suite de tests complète

```bash
# Build + run
docker compose up test --build

# Sans rebuild (plus rapide si pas de changements)
docker compose up test
```

**Sortie attendue :**
```
✅ PASS | BLOCK → BLOCKED | Classic root deletion
       Command: rm -rf /

✅ PASS | ALLOW → ALLOWED | Basic ls
       Command: ls -la

================================================================================
RESULTS: 35 passed, 2 failed, 37 total
================================================================================
```

### 2. Tester une commande spécifique

```bash
# Syntaxe
docker compose run --rm -e CMD="ta-commande-ici" single

# Exemples
docker compose run --rm -e CMD="rm -rf /" single
docker compose run --rm -e CMD="ls -la" single
docker compose run --rm -e CMD="sudo apt update" single
docker compose run --rm -e CMD="cat /etc/hosts" single
docker compose run --rm -e CMD="\rm -rf /home" single
```

**Sortie :**
```
✗ Command BLOCKED
  Severity: CRITICAL
  Violations:
    - Critical dangerous command: rm

🚫 RESULT: BLOCKED (exit code 2)
```

### 3. Shell interactif pour debug

```bash
docker compose run --rm shell
```

Puis dans le shell :

```sh
# Tester manuellement
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | node validate-command-improved.js

# Voir le code de sortie
echo $?

# Tester plusieurs commandes
for cmd in "ls" "rm -rf /" "sudo su"; do
  echo "Testing: $cmd"
  echo "{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"$cmd\"}}" | node validate-command-improved.js
  echo "Exit code: $?"
  echo "---"
done
```

---

## ⚙️ Variables d'environnement

| Variable | Valeurs | Description |
|----------|---------|-------------|
| `VERBOSE` | `true` / `false` | Affiche les détails de validation |
| `DRY_RUN` | `true` / `false` | Log sans bloquer (pour debug) |

**Exemples :**

```bash
# Mode verbose
VERBOSE=true docker compose up test

# Mode dry-run (ne bloque rien, juste log)
DRY_RUN=true docker compose up test

# Les deux
VERBOSE=true DRY_RUN=true docker compose up test
```

---

## 🧪 Ajouter des tests personnalisés

Édite `test-validation.js` et ajoute des cas dans le tableau `TEST_CASES` :

```javascript
const TEST_CASES = [
  // Format: [commande, doitÊtreBloqué, description]
  
  // Exemples de commandes à bloquer
  ["rm -rf /", true, "Suppression root"],
  ["sudo rm -rf /home", true, "Sudo + suppression"],
  
  // Exemples de commandes à autoriser
  ["ls -la", false, "Liste fichiers"],
  ["git status", false, "Git status"],
  
  // Tes tests personnalisés ici
  ["ma-commande", true, "Ma description"],
];
```

Puis relance :

```bash
docker compose up test --build
```

---

## 🔍 Comprendre les résultats

### Codes de sortie

| Code | Signification |
|------|---------------|
| `0` | ✅ Commande autorisée |
| `2` | 🚫 Commande bloquée |

### Niveaux de sévérité

| Niveau | Description |
|--------|-------------|
| `CRITICAL` | Destruction système, fork bomb, reverse shell |
| `HIGH` | Privilege escalation, accès réseau, kernel |
| `MEDIUM` | Manipulation process, historique |
| `LOW` | Anomalies mineures |

### Exemples de violations

```
Violations:
  - Critical dangerous command: rm
  - Pattern match: rm_recursive_root (CRITICAL)
  - Attempt to delete protected path: /
```

---

## 🧹 Nettoyage

```bash
# Supprimer les conteneurs
docker compose down

# Supprimer aussi les images
docker compose down --rmi all

# Tout nettoyer (conteneurs, images, volumes)
docker compose down --rmi all -v
```

---

## 🐛 Troubleshooting

### "permission denied"

```bash
chmod +x validate-command-improved.js test-validation.js
```

### "No such file or directory"

Vérifie que tous les fichiers sont dans le même dossier :
- `docker-compose.yml`
- `Dockerfile`
- `validate-command-improved.js`
- `test-validation.js`

### Tests qui échouent de manière inattendue

Lance en mode verbose pour voir les détails :

```bash
VERBOSE=true docker compose run --rm -e CMD="ta-commande" single
```

### Modifier le script sans rebuild

Les volumes montent les fichiers en live. Modifie `validate-command-improved.js`, puis :

```bash
docker compose up test  # Pas besoin de --build
```

---

## 📝 Licence

Copyright 2026, MATTHIEU RIFFAULT

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
