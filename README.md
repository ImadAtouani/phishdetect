# 🎣 PhishDetect

[![CI](https://github.com/ImadAtouani/phishdetect/actions/workflows/ci.yml/badge.svg)](https://github.com/ImadAtouani/phishdetect/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/ImadAtouani/phishdetect)](https://github.com/ImadAtouani/phishdetect/releases/latest)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Détecteur d'URL de phishing en Python, sans dépendance. Il analyse **le texte de l'adresse**, sans jamais ouvrir la page : aucun risque de déclencher un piège, ni de prévenir l'attaquant qu'un lien a été vérifié.

![Fenêtre de PhishDetect : аpple.com, écrit avec un « а » cyrillique, est jugé dangereux](docs/app.png)

## Télécharger l'application (Windows)

Téléchargez **PhishDetect.exe** depuis la [dernière version](https://github.com/ImadAtouani/phishdetect/releases/latest), puis lancez-le : rien à installer, pas besoin de Python.

L'exécutable n'est pas signé (un certificat de signature est payant). Au premier lancement, Windows SmartScreen peut afficher « Windows a protégé votre ordinateur » : cliquez sur **Informations complémentaires**, puis **Exécuter quand même**. Le fichier est construit par la [CI](.github/workflows/ci.yml) de ce dépôt, à partir du code source publié, et son empreinte SHA-256 figure dans la note de version :

```powershell
Get-FileHash PhishDetect.exe
```

## Utilisation depuis le code source

### Application

```bash
python -m phishdetect.app
```

Collez une adresse : le verdict se met à jour pendant la frappe, sans réseau. Le bouton « Vérifier l'âge du domaine » est le seul qui envoie quelque chose, et il n'envoie que le nom de domaine. L'application utilise Tkinter, fourni avec Python sous Windows. Sous Debian ou Ubuntu : `sudo apt install python3-tk`.

### Terminal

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

## Imitation de marques

C'est la technique la plus efficace contre un humain : un nom qui ressemble, au premier coup d'œil, à celui d'un service connu. PhishDetect compare chaque domaine à une liste de [56 marques](phishdetect/brands.py) souvent visées en France (banques, impôts, Ameli, La Poste, PayPal, Apple, Microsoft…).

```
URL      : https://аpple.com/verify
Domaine  : аpple.com (xn--pple-43d.com)
Verdict  : dangereux (88/100)
  - imite Apple (apple) avec des lettres d'un autre alphabet : аpple
  - nom de domaine international (punycode) : аpple.com
  - mots typiques du phishing : verify
```

| Technique | Exemples | Détection |
|---|---|---|
| Homoglyphes | `аpple.com` (« а » cyrillique), `paypa1.com`, `rnicrosoft.com` | Chaque caractère est ramené à la lettre latine qu'il imite, puis le résultat est comparé aux marques. |
| Mélange d'alphabets | `exаmple.com` | Un nom qui mêle latin et cyrillique n'a presque jamais de raison légitime. |
| Typosquatting | `pyapal.com`, `facebok.com`, `paypall.com` | Distance de Damerau-Levenshtein : nombre de lettres ajoutées, oubliées, remplacées ou inversées. |
| Combosquatting | `paypal-securite.com`, `paypal.com.secure-login.xyz`, `credit-agricole-securite.com` | Le nom de la marque, hors de ses domaines officiels. |
| Autre extension | `google.com.br` | Peut-être un site local de la marque, mais absent de la liste officielle : indice faible. |

Les marques qui sont aussi des mots courants (Free, Orange, Apple, Amazon…) demandent un mot typique du phishing à côté : `orange-facture.com` est signalé, `orange-county.com` non. Un domaine officiel, comme `www.paypal.com`, est reconnu comme tel, sauf sur les services où chacun peut publier sa page (`sites.google.com`, Google Forms, `paypal.me`, pages perso `*.free.fr`) : une page de phishing peut s'y trouver.

## Âge du domaine (RDAP)

```bash
python -m phishdetect --age "https://paypal-securite.com"
```

La plupart des domaines de phishing n'ont que quelques jours : ils sont achetés pour une campagne, puis abandonnés dès qu'ils sont bloqués. L'option `--age` demande la date d'enregistrement au registre du domaine avec [RDAP](https://www.icann.org/rdap), le successeur de WHOIS, qui répond en JSON.

| Âge | Indice |
|---|---|
| moins de 30 jours | fort |
| moins de 6 mois | moyen |
| inconnu du registre | moyen (jamais enregistré, ou déjà supprimé) |

Seul le nom de domaine (`paypal-securite.com`) est envoyé, jamais l'URL complète, et toujours en HTTPS. Le serveur à interroger vient de la [liste officielle de l'IANA](https://data.iana.org/rdap/dns.json). Quelques extensions, comme `.ma`, n'ont pas encore de serveur RDAP : l'âge est alors indiqué comme inconnu. Sans l'option, l'outil n'utilise pas le réseau.

## Modèle de machine learning

Une régression logistique juge si **le nom de domaine** ressemble à un domaine de phishing, comme `docu-sign22022023docs19-1312962597.cos.ap-seoul.myqcloud.com` ou `secure-update-account-verify.top`. Elle repère ce que les règles ne décrivent pas : suites de chiffres, noms générés au hasard, assemblages de mots, extensions…

```
URL      : https://secure-update-account-verify.top/login
Domaine  : secure-update-account-verify.top
Verdict  : dangereux (79/100)
  - le modèle juge ce nom de domaine typique du phishing (probabilité 100 %)
  - extension souvent utilisée pour le phishing : .top
  - mots typiques du phishing : login, verify, account, secure, update
  - nom de domaine avec plusieurs tirets
```

**Données :** [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (A. Prasad et S. Chandra, 2024, licence CC BY 4.0), soit 235 795 URL. Après dédoublonnage, il reste 218 879 noms de domaine, dont 84 087 de phishing. 80 % servent à l'apprentissage et 20 % au test.

**Un biais à connaître :** dans ce jeu, toutes les URL légitimes sont des pages d'accueil en `https://www.`, sans chemin. Un modèle qui verrait toute l'URL apprendrait seulement « un chemin, ou pas de `www`, c'est du phishing ». Le modèle ne voit donc que le nom de domaine, sans `www.` : trigrammes de caractères, longueur, chiffres, tirets, entropie, extension.

**Résultats sur les 43 776 noms de test, jamais vus pendant l'apprentissage :**

| Seuil | Phishing détecté (rappel) | Faux positifs |
|---|---|---|
| 50 % | 71,5 % | 3,71 % |
| **80 %** (indice moyen) | 62,7 % | 0,54 % |
| **95 %** (indice fort) | 53,4 % | 0,07 % |

Les seuils sont volontairement élevés. Le modèle est un indice parmi d'autres, et une fausse alerte sur un site honnête coûte cher en confiance. Beaucoup de domaines de phishing ont d'ailleurs un nom banal : ce sont les autres règles et l'âge du domaine qui les trahissent.

Le modèle tient dans [`model.json`](phishdetect/model.json) (60 Ko) et se calcule en Python pur. Pour le réentraîner, sans aucune bibliothèque :

```bash
python training/train_model.py PhiUSIIL_Phishing_URL_Dataset.csv
```

## Lire l'adresse comme un navigateur

Un analyseur qui lit une adresse autrement que le navigateur peut être trompé. L'adresse est donc normalisée comme dans un navigateur (norme WHATWG URL) avant l'analyse :

- `\` est lu comme `/` : `https://evil.example\.paypal.com` mène à `evil.example`, et l'adresse est signalée ;
- les codes `%xx` du nom de domaine sont décodés : `http://%31%38%35.12.4.7` est une IP ;
- les caractères « pleine largeur » sont ramenés à l'ASCII : `１８５．１２．４．７` aussi ;
- les IP déguisées en nombre (`http://3232235777`) ou en hexadécimal sont reconnues.
- le punycode est calculé comme dans un navigateur (norme UTS #46) : `faß.de` garde son `ß`, et un nom contenant un caractère invisible est refusé, alors que l'encodage `idna` de Python les ferait disparaître.

## Indices détectés

| Indice | Exemple | Pourquoi c'est suspect |
|---|---|---|
| Adresse IP | `http://185.12.4.7/`, `http://3232235777/` | Un vrai service a un nom de domaine. Le second exemple est une IP déguisée en nombre. |
| `@` dans l'adresse | `paypal.com@evil.example` | Tout ce qui précède `@` est ignoré : le site visité est `evil.example`. |
| `\` dans l'adresse | `evil.example\.paypal.com` | Le navigateur le lit comme `/` : le vrai site est `evil.example`. |
| Punycode | `xn--pple-43d.com` | Nom international, qui peut imiter un nom connu avec des lettres d'un autre alphabet. |
| Raccourcisseur | `bit.ly/…` | La vraie destination est cachée. |
| Extension à risque | `.xyz`, `.tk`, `.zip` | Extensions gratuites ou très bon marché, ou qui ressemblent à des noms de fichiers. |
| Redirection | `?next=https://…` | Une autre adresse est cachée dans le lien. |
| Sous-domaines en cascade | `a.b.c.example.com` | Permet de placer un nom connu au début de l'adresse. |
| Tirets multiples | `my-secure-bank.com` | Fréquent dans les noms fabriqués pour faire illusion. |
| Port inhabituel, `http`, adresse très longue | | Indices faibles, mais qui s'additionnent. |
| Mots typiques | `login`, `verify`, `compte`, `colis` | Vocabulaire de l'urgence et de l'identification. |

Chaque indice a un poids, et le score est leur somme, plafonnée à 100 : **dangereux** à partir de 60, **suspect** à partir de 30. Aucun indice ne prouve à lui seul un phishing, et l'absence d'indice ne prouve pas qu'un lien est sûr.

## Confidentialité et sécurité

- L'adresse analysée n'est **jamais ouverte** : ni page téléchargée, ni requête vers le site.
- Sans l'option `--age` (ou le bouton correspondant), l'outil n'utilise pas le réseau. Avec elle, seul le nom de domaine part vers son registre, en HTTPS.
- Les textes issus d'une URL sont neutralisés avant affichage : une adresse piégée ne peut ni piloter le terminal ni inverser le sens d'écriture (U+202E).

## Construire l'exécutable

```bash
pip install . pyinstaller
pyinstaller --onefile --windowed --name PhishDetect --icon phishdetect/assets/icon.ico --add-data "phishdetect/assets;phishdetect/assets" --add-data "phishdetect/model.json;phishdetect" packaging/phishdetect_app.py
```

## Tests

```bash
python -m unittest discover -s tests -v
```

La CI exécute les tests sous Linux, Windows et macOS (Python 3.10 et 3.13), construit l'exécutable et vérifie qu'il démarre. Pour un tag de version, elle publie la release avec l'exécutable et son empreinte. Aucun test ne contacte de vrai serveur : le réseau est simulé.

## Feuille de route

- [x] Analyse de l'URL (IP, `@`, punycode, extensions, redirections…)
- [x] Typosquatting et homoglyphes (`paypa1.com`, `аpple.com` avec un « а » cyrillique)
- [x] Âge du domaine avec RDAP, sur demande
- [x] Modèle de machine learning
- [x] Application Windows
- [x] Intégration continue, documentation et version 1.0.0 avec un `.exe` Windows

## Licence

MIT
