# Documentation des Vulnérabilités et Corrections

## Résumé

| Vulnérabilité | Fichier | Solution |
|--------------|---------|----------|
| XSS Réfléchi | `xss_r/source/low.php` | `htmlspecialchars()` + CSP |
| XSS Stocké | `xss_s/source/low.php` + `dvwaPage.inc.php` | Requêtes préparées + `htmlspecialchars()` |
| XSS DOM | `xss_d/index.php` | Whitelist + Validation serveur |
| SQL Injection | `sqli/source/low.php` | Requêtes préparées + Validation |

---

## 1. XSS Réfléchi

**Problème :** Injection directe de `$_GET['name']` dans le HTML sans échappement.

**Exploitation :** `?name=<script>alert('XSS')</script>`

**Solution :** `htmlspecialchars($name, ENT_QUOTES | ENT_HTML5, 'UTF-8')` + Headers CSP

---

## 2. XSS Stocké

**Problème :** Données stockées avec `mysqli_real_escape_string()` (protège SQL mais pas XSS) puis réaffichées sans échappement.

**Exploitation :** Formulaire avec `<script>alert('XSS')</script>` → permanent pour tous les visiteurs.

**Solution :** Requêtes préparées + `htmlspecialchars()` avant stockage ET à l'affichage + Modification `dvwaGuestbook()`

---

## 3. XSS DOM

**Problème :** JavaScript lit directement depuis l'URL : `document.location.href` → injection dans DOM.

**Exploitation :** `?default=<script>alert('XSS')</script>`

**Solution :** Whitelist PHP `['English', 'French', 'Spanish', 'German']` + Validation serveur + Génération HTML sécurisée

---

## 4. SQL Injection

**Problème :** Concaténation SQL directe : `WHERE user_id = '$id'`

**Exploitation :** `?id=1' UNION SELECT user, password FROM users-- -`

**Solution :** Requêtes préparées `mysqli_prepare()` + Validation `is_numeric()` + Type casting `intval()`

---

## Headers CSP

```php
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';");
header("X-XSS-Protection: 1; mode=block");
```

---

## Bonnes Pratiques

- **XSS** : Toujours `htmlspecialchars()` avant affichage
- **SQLi** : Toujours requêtes préparées, jamais concaténation
- **Validation** : Côté serveur ET client (ne jamais faire confiance au client seul)
