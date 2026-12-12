#!/usr/bin/env python3
import argparse
import getpass
import http.cookiejar
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLIENT_PATH = Path(
    os.environ.get("MEDHE_HE_CLIENT", ROOT / "build" / "medhe_he_client")
).resolve()


class BackendError(RuntimeError):
    def __init__(self, status, code, message):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.code = code


def validate_server_url(value):
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise argparse.ArgumentTypeError("Le serveur doit être une URL HTTP(S) locale.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise argparse.ArgumentTypeError("L’URL du serveur ne doit pas contenir de chemin ou de paramètres.")
    hostname = parsed.hostname.casefold()
    if hostname != "localhost":
        try:
            if not ipaddress.ip_address(hostname).is_loopback:
                raise argparse.ArgumentTypeError("Seuls les serveurs localhost sont autorisés.")
        except ValueError as error:
            raise argparse.ArgumentTypeError("Seuls les serveurs localhost sont autorisés.") from error
    return value.rstrip("/")


def post_json(opener, url, payload, csrf_token=None):
    headers = {"Content-Type": "application/json"}
    if csrf_token:
        headers["X-CSRF-Token"] = csrf_token
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with opener.open(request, timeout=130) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        try:
            body = json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            body = {}
        message = body.get("message", "La requête au backend a échoué.")
        raise BackendError(error.code, body.get("error"), message) from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"Impossible de joindre le backend local : {error.reason}") from error


def check_backend(opener, base_url):
    health_url = f"{base_url}/api/health"
    try:
        with opener.open(health_url, timeout=3) as response:
            content_type = response.headers.get("Content-Type", "")
            if "application/json" not in content_type.lower():
                raise RuntimeError(
                    "Un serveur statique répond à cette adresse, pas l’API MedHE. "
                    "Arrêtez-le avec Ctrl+C puis lancez "
                    "`python3 backend/app.py serve --port 8765`."
                )
            try:
                payload = json.loads(response.read())
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                raise RuntimeError("Le backend a renvoyé un état de santé invalide.") from error
    except urllib.error.HTTPError as error:
        raise RuntimeError(
            f"L’API MedHE répond avec HTTP {error.code}. "
            "Vérifiez que `python3 backend/app.py serve --port 8765` est lancé."
        ) from error
    except urllib.error.URLError as error:
        raise RuntimeError(
            "Le backend local ne répond pas. Dans un premier terminal, lancez "
            "`python3 backend/app.py serve --port 8765` et laissez-le ouvert, "
            "puis relancez cette commande."
        ) from error
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        raise RuntimeError("Le backend local n’a pas confirmé qu’il est prêt.")
    return payload


def run():
    parser = argparse.ArgumentParser(
        description="Chiffre localement des caractéristiques et demande une inférence CKKS."
    )
    parser.add_argument(
        "--server",
        type=validate_server_url,
        default="http://127.0.0.1:8765",
        help="URL locale du backend (HTTP ou HTTPS)",
    )
    parser.add_argument(
        "--ca-cert",
        type=Path,
        help="Certificat CA à utiliser avec un serveur HTTPS local auto-signé",
    )
    args = parser.parse_args()
    parsed_server = urllib.parse.urlsplit(args.server)
    if args.ca_cert and parsed_server.scheme != "https":
        parser.error("--ca-cert ne peut être utilisé qu’avec une URL HTTPS.")
    if args.ca_cert and not args.ca_cert.is_file():
        parser.error("Le fichier indiqué par --ca-cert est introuvable.")

    if not CLIENT_PATH.is_file():
        raise RuntimeError(
            f"Client C++ introuvable : {CLIENT_PATH}. Compilez avec cmake --build build."
        )

    cookie_jar = http.cookiejar.CookieJar()
    handlers = [urllib.request.HTTPCookieProcessor(cookie_jar)]
    if args.ca_cert:
        handlers.append(
            urllib.request.HTTPSHandler(
                context=ssl.create_default_context(cafile=args.ca_cert)
            )
        )
    opener = urllib.request.build_opener(*handlers)
    health = check_backend(opener, args.server)
    if health.get("inference_ready") is not True:
        raise RuntimeError(
            health.get(
                "message",
                "Aucun modèle n’est configuré ; l’inférence est désactivée.",
            )
        )
    email = input("Courriel : ").strip()
    password = getpass.getpass("Mot de passe : ")
    credentials = {"email": email, "password": password}
    try:
        login = post_json(opener, f"{args.server}/api/auth/login", credentials)
    except BackendError as error:
        if error.code != "two_factor_required":
            raise
        credentials["totp_code"] = input("Code de l’application d’authentification : ").strip()
        login = post_json(opener, f"{args.server}/api/auth/login", credentials)
    if login.get("user", {}).get("must_change_password"):
        raise RuntimeError(
            "Changez votre mot de passe provisoire dans l’interface web avant l’inférence."
        )
    csrf_token = login.get("csrf_token")
    if not isinstance(csrf_token, str) or not csrf_token:
        raise RuntimeError("Le backend n’a pas fourni de jeton CSRF.")

    print("Saisissez les caractéristiques numériques normalisées dans [-1, 1], séparées par des virgules.")
    features = input("Caractéristiques : ").strip()
    patient_pseudonym = input(
        "Identifiant pseudonymisé (laisser vide pour ne pas historiser) : "
    ).strip()
    if patient_pseudonym and not re.fullmatch(r"PAT-[0-9A-F]{16}", patient_pseudonym):
        raise RuntimeError("Identifiant invalide; utilisez un identifiant créé dans la page Dossiers.")
    process = None
    communicated = False
    try:
        process = subprocess.Popen(
            [str(CLIENT_PATH)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        process.stdin.write(f"FEATURES\t{features}\n")
        process.stdin.flush()
        request_line = process.stdout.readline()
        if not request_line.startswith("REQUEST\t"):
            diagnostic = process.stderr.read().strip()
            raise RuntimeError(
                diagnostic or "Le client C++ n’a pas produit de requête chiffrée."
            )

        inference_payload = {
            "request_b64": request_line.rstrip("\r\n").split("\t", 1)[1]
        }
        if patient_pseudonym:
            inference_payload["patient_pseudonym"] = patient_pseudonym
        encrypted_response = post_json(
            opener,
            f"{args.server}/api/he/infer",
            inference_payload,
            csrf_token,
        )
        result_b64 = encrypted_response.get("encrypted_result_b64")
        if not isinstance(result_b64, str) or not result_b64:
            raise RuntimeError("Le backend n’a pas retourné de résultat chiffré.")
        process.stdin.write(f"RESPONSE\t{result_b64}\n")
        process.stdin.close()
        process.stdin = None

        result_line = process.stdout.readline()
        remainder, diagnostic = process.communicate()
        communicated = True
        if process.returncode != 0:
            raise RuntimeError(
                diagnostic.strip() or "Le client C++ n’a pas pu déchiffrer le résultat."
            )
        if not result_line.startswith("RESULT\t") or remainder:
            raise RuntimeError("Le client C++ a retourné une réponse invalide.")
        probability = float(result_line.rstrip("\r\n").split("\t", 1)[1])
        print(f"Probabilité expérimentale : {probability:.6f}")
        if encrypted_response.get("analysis_id") is not None:
            print(f"Analyse chiffrée historisée : {encrypted_response['analysis_id']}")
        print("Résultat de recherche uniquement — ce n’est pas un diagnostic médical.")
    finally:
        if process is not None:
            if process.stdin and not process.stdin.closed:
                process.stdin.close()
            process.stdin = None
            if process.poll() is None:
                process.kill()
            if not communicated:
                process.communicate()


if __name__ == "__main__":
    try:
        run()
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Erreur : {error}", file=sys.stderr)
        sys.exit(1)
