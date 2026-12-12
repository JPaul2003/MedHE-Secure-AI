# MedHE Secure AI

Plateforme de recherche sur l'inférence privée et le chiffrement homomorphe.
Le service local réunit une API d'authentification, des permissions par rôle,
des dossiers pseudonymisés limités et un moteur C++ fondé sur Microsoft SEAL
CKKS.

## État de disponibilité

- Aucun jeu de données ni modèle pré-entraîné n'est distribué.
- Les fichiers CSV de benchmarks synthétiques ont été retirés. Les pages
  Résultats et Rapports n'affichent que l'état de qualification et les
  indicateurs opérationnels.
- L'API refuse l'inférence tant qu'un fichier de configuration de modèle à deux
  caractéristiques n'est pas fourni explicitement via `MEDHE_MODEL_CONFIG`.
- La configuration d'un modèle n'est pas une preuve de validation clinique.
  Aucun usage de soins, diagnostic ou données de santé réelles n'est autorisé
  par défaut.
- Le backend n'écoute que sur localhost. HTTPS local est disponible, mais
  cette configuration n'est pas un déploiement de production.

Les données de test restent confinées aux fixtures des tests automatisés ; elles
ne sont ni proposées dans l'interface ni utilisées par le serveur d'inférence.

## Compilation et tests

Prérequis : CMake 3.16+, un compilateur C++17 et Python 3. Microsoft SEAL 4.1.2
est récupéré par CMake si aucune installation compatible n'est disponible.

```sh
cmake -S . -B build
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

Les programmes de benchmark exigent un CSV autorisé et un chemin de sortie
explicitement fournis. Aucun fichier de données n'est fourni par le dépôt :

```sh
./build/medhe_demo --dataset donnees-autorisees.csv rapport-classique.csv
./build/medhe_he_demo --dataset donnees-autorisees.csv rapport-ckks.csv
```

Le parcours CKKS exige des caractéristiques normalisées dans `[-1, 1]`. Les
résultats mesurent un protocole informatique et ne valident pas un modèle
médical. Ne placez pas de données sensibles dans les répertoires servis par le
site.

## Backend local

Sur Debian/Ubuntu, installez les dépendances Python dans un environnement
virtuel, pas dans le Python système :

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python backend/app.py create-admin
python backend/app.py serve --port 8765
```

`create-admin` ne peut créer qu'un administrateur initial. Le mot de passe est
saisi sans affichage. Si le port est déjà utilisé, ne démarrez pas une seconde
instance : arrêtez proprement l'ancien serveur avant de le relancer. Ouvrez
ensuite `http://localhost:8765`.

Les pages protégées sont contrôlées côté serveur. Les rôles administrateur,
médecin, chercheur, client et auditeur disposent de permissions distinctes.
Les dossiers ne stockent que des pseudonymes et les ciphertexts associés ; ils
n'acceptent ni identifiants directs ni texte clinique. Les rapports exportables
en JSON, CSV et PDF ne contiennent que des volumes opérationnels agrégés.

La base SQLite est créée sous `data/auth.sqlite3` et exclue de Git. Les sessions,
journaux d'audit, secrets TOTP et sauvegardes doivent être traités comme des
données sensibles. Le service local n'est pas conçu pour être exposé au réseau.

## Configuration explicite du modèle CKKS

Aucun modèle n'est configuré par défaut ; `/api/health` signale
`inference_ready: false` et `/api/he/infer` répond avec HTTP 503. Le moteur
serveur n'entraîne aucun modèle et ne génère aucune donnée synthétique pendant
une requête.

Pour une expérimentation autorisée, l'opérateur doit fournir un fichier texte
UTF-8 au format strict suivant :

```text
MEDHE-LOGISTIC-MODEL-V1
features=<deux noms de variables séparés par une virgule>
weights=<deux coefficients finis séparés par une virgule>
bias=<un coefficient fini>
```

Le dépôt ne fournit volontairement aucune valeur de poids ou de biais. Le
fichier doit provenir d'un processus de modélisation documenté, être protégé
contre les modifications non autorisées et rester hors du répertoire web.
Définissez son chemin avant le démarrage du backend :

```sh
export MEDHE_MODEL_CONFIG=/chemin/protege/modele.conf
python backend/app.py serve --port 8765
```

L'API vérifie le format et les limites numériques, puis transmet explicitement
ce fichier au processus C++. Ces contrôles ne valident ni la provenance, ni la
qualité, ni l'aptitude clinique du modèle. La page d'inférence reste bloquée
tant que la configuration est absente ou invalide.

## Client local et inférence chiffrée

Le client C++ conserve sa clé secrète localement ; le serveur reçoit le
ciphertext et les clés d'évaluation. La page web d'inférence est servie par un
compagnon local sur le port 8766. Elle ne s'ouvre que si le backend et le
modèle configuré sont disponibles :

```sh
source .venv/bin/activate
python scripts/inference_bridge.py
```

Le backend doit déjà fonctionner sur le port 8765 et le client
`build/medhe_he_client` doit être compilé. Pour HTTPS local, transmettez le
certificat au compagnon :

```sh
python scripts/inference_bridge.py \
  --server https://localhost:8765 --ca-cert data/local-cert.pem
```

## HTTPS local

Un certificat auto-signé peut être créé pour localhost. Cette configuration
locale ne suffit pas pour un déploiement de production :

```sh
mkdir -p data
openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -keyout data/local-key.pem -out data/local-cert.pem \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 data/local-key.pem
python backend/app.py serve --port 8765 \
  --tls-cert data/local-cert.pem --tls-key data/local-key.pem
```

## Tests Python

Dans l'environnement virtuel activé :

```sh
python -m unittest backend.test_app scripts.test_inference_bridge
```

## Conditions préalables à un déploiement professionnel

Un déploiement réseau ou clinique nécessite des décisions et des validations
qui ne sont pas fournies par ce dépôt : environnement et juridiction
d'hébergement, exigences réglementaires, modèle de menace, gestion des clés et
sauvegardes, contrôle indépendant de la cryptographie, politique des données,
validation clinique et plan de réponse aux incidents. Ces éléments doivent
être définis avec les responsables sécurité, conformité et clinique avant
toute utilisation réelle.
