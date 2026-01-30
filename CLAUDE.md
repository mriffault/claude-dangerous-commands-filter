# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Projet

Systeme de validation de securite pour Claude Code, implemente sous forme de hook "PreToolUse". Il intercepte et valide les commandes shell avant leur execution via un script JavaScript execute par Node.js. Zero dependance externe.

## Commandes

```bash
# Lancer tous les tests (build + run)
docker compose up test --build

# Sans rebuild (les volumes montent les fichiers en live)
docker compose up test

# Mode verbose
VERBOSE=true docker compose up test --build

# Mode dry-run (log sans bloquer)
DRY_RUN=true docker compose up test

# Tester une commande specifique
docker compose run --rm -e CMD="rm -rf /" single

# Shell interactif pour debug manuel
docker compose run --rm shell

# Dans le shell : tester manuellement
echo '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | node validate-command-improved.js

# Nettoyage complet
docker compose down --rmi all -v
```

## Architecture

Deux fichiers principaux :

- **validate-command-improved.js** : Script de validation. Lit du JSON sur stdin (`tool_name` + `tool_input.command`), retourne exit code 0 (autorise) ou 2 (bloque). Contient la classe `CommandValidator` qui applique une validation multi-couches.
- **test-validation.js** : Suite de tests (115 cas, dont 3 tests speciaux). Tableau `TEST_CASES` au format `[commande, doitEtreBloqu, description]` + `SPECIAL_TESTS` pour les cas de tool_name.

### Couches de validation (dans `CommandValidator`)

1. **Splitting de commandes chainees** : Decoupe sur `&&`, `||`, `;`, `\n` et validation de chaque segment
2. **Blocklists** : Commandes classees par categorie (CRITICAL, PRIVILEGE, NETWORK, SYSTEM, PERMISSION, DEBUG, EXEC, MISC_DANGEROUS, etc.)
3. **Allowlists** : Commandes sures explicitement autorisees (SAFE, DEV, FILE, ARCHIVE, NETWORK_DIAG)
4. **55+ patterns regex** : Detection de vecteurs d'attaque (fork bombs, RCE, exfiltration, shell -c, interpreter system(), bash encoding, docker escape, LD_PRELOAD, brace expansion, etc.)
5. **Protection de chemins** : Chemins systeme critiques proteges en ecriture/suppression, normalisation des chemins (`//`, `/./`, `/../`)
6. **Detection manipulation fichiers sensibles** : mv, cp, ln, truncate, sed -i sur /etc/passwd, /etc/shadow, etc.
7. **Normalisation** : Prevention des contournements (backslash, quotes, whitespace, variables, subshell)

### Niveaux de severite

| Niveau   | Exemples                                            |
|----------|-----------------------------------------------------|
| CRITICAL | Destruction disque, fork bomb, reverse shell        |
| HIGH     | Escalade de privileges, outils reseau, kernel       |
| MEDIUM   | Manipulation process, historique, boucles infinies  |
| LOW      | Anomalies mineures                                  |

### Logging

Les evenements de securite sont logues en JSON dans `~/.claude/security.log` (timestamp, commande, violations, severite, patterns).

## Variables d'environnement

| Variable              | Description                    |
|-----------------------|--------------------------------|
| `CLAUDE_HOOK_VERBOSE` | Affiche les details de validation |
| `CLAUDE_HOOK_DRY_RUN` | Log sans bloquer               |
| `VERBOSE`             | Alias via docker-compose       |
| `DRY_RUN`             | Alias via docker-compose       |

## Ajouter des tests

Editer `test-validation.js`, ajouter des entrees dans le tableau `TEST_CASES` :
```javascript
["ma-commande", true, "Description du test"],
```
Puis relancer `docker compose up test`.
