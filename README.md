# 🎣 PhishDetect

Détecteur d'URL de phishing en Python, sans dépendance. Il analyse **le texte de l'adresse**, sans jamais ouvrir la page : aucun risque de déclencher un piège, ni de prévenir l'attaquant qu'un lien a été vérifié.

> 🚧 Projet en cours de développement : voir la feuille de route.

## Utilisation

```bash
python -m phishdetect "http://paypal.com@185.12.4.7/login"
```

```
URL      : http://paypal.com@185.12.4.7/login
Domaine  : 185.12.4.7
Verdict  : dangereux (86/100)
  - adresse IP au lieu d'un nom de domaine
  - « @ » dans l'adresse : le vrai site est « 185.12.4.7 », pas « paypal.com »
  - connexion non chiffrée (http)
  - mots typiques du phishing : login
```

Plusieurs adresses peuvent être analysées d'un coup. Pensez aux guillemets : `&` et `?` ont un sens particulier dans le terminal.

## Indices détectés

| Indice | Exemple | Pourquoi c'est suspect |
|---|---|---|
| Adresse IP | `http://185.12.4.7/`, `http://3232235777/` | Un vrai service a un nom de domaine. Le second exemple est une IP déguisée en nombre. |
| `@` dans l'adresse | `paypal.com@evil.example` | Tout ce qui précède `@` est ignoré : le site visité est `evil.example`. |
| Punycode | `xn--pple-43d.com` | Nom international, qui peut imiter un nom connu avec des lettres d'un autre alphabet. |
| Raccourcisseur | `bit.ly/…` | La vraie destination est cachée. |
| Extension à risque | `.xyz`, `.tk`, `.zip` | Extensions gratuites ou très bon marché, ou qui ressemblent à des noms de fichiers. |
| Redirection | `?next=https://…` | Une autre adresse est cachée dans le lien. |
| Sous-domaines en cascade | `a.b.c.example.com` | Permet de placer un nom connu au début de l'adresse. |
| Tirets multiples | `my-secure-bank.com` | Fréquent dans les noms fabriqués pour faire illusion. |
| Port inhabituel, `http`, adresse très longue | | Indices faibles, mais qui s'additionnent. |
| Mots typiques | `login`, `verify`, `compte`, `colis` | Vocabulaire de l'urgence et de l'identification. |

Chaque indice a un poids, et le score est leur somme, plafonnée à 100 : **dangereux** à partir de 60, **suspect** à partir de 30. Aucun indice ne prouve à lui seul un phishing, et l'absence d'indice ne prouve pas qu'un lien est sûr.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Feuille de route

- [x] Analyse de l'URL (IP, `@`, punycode, extensions, redirections…)
- [ ] Typosquatting et homoglyphes (`paypa1.com`, `аpple.com` avec un « а » cyrillique)
- [ ] Âge du domaine avec RDAP, sur demande
- [ ] Modèle de machine learning
- [ ] Application Windows
- [ ] Intégration continue, documentation et version 1.0.0

## Licence

MIT
