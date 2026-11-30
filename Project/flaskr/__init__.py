from flask import Flask, request, render_template, current_app, g
import csv
import os
import sqlite3
import click
from .db import *

def create_app(test_config=None):
    #response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    #response.headers['X-Content-Type-Options'] = 'nosniff'

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY='dev',
        DATABASE=os.path.join(app.instance_path, 'flaskr.sqlite'),
    )

    if test_config is None:
        # load the instance config, if it exists, when not testing
        app.config.from_pyfile('config.py', silent=True)
    else:
        # load the test config if passed in
        app.config.from_mapping(test_config)

    #app = Flask(__name__)

    from . import db
    db.init_app(app)

    def get_db():
        if 'db' not in g:
            g.db = sqlite3.connect(
                current_app.config['DATABASE'],
                detect_types=sqlite3.PARSE_DECLTYPES
            )
            g.db.row_factory = sqlite3.Row

        return g.db
    #app = Flask(__name__)

    @app.route("/login", methods=['GET', 'POST'])
    def login():
        nonce = bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
        db = get_db()
        if request.method == "POST":
            cursor = db.cursor()
            try:
                credentials = request.form
            except:
                credentials = False
            if credentials != False:
                if credentials.get("username") and credentials.get("password"):
                    username = credentials.get("username")
                    password = credentials.get("password")
                    uid = match_user_db(username, password)
                    if uid != False:
                        new_master_password = credentials.get("new_master_password")
                        if new_master_password:
                            change_password_db(username, password, new_master_password, nonce)

                        service_add = credentials.get("service_add")
                        username_add = credentials.get("username_add")
                        password_add = credentials.get("password_add")
                        if service_add and username_add and password_add:
                            salt = os.urandom(16)
                            kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024)
                            key = kdf.derive(bytes(password, encoding="UTF-8"))  # 32 bytes = AES-256 key

                            cipher_service = AESGCM(key).encrypt(nonce, service_add.encode("utf-8"), None)
                            blob_service = base64.b64encode(nonce + cipher_service).decode("ascii")
                            cipher_username = AESGCM(key).encrypt(nonce, username_add.encode("utf-8"), None)
                            blob_username = base64.b64encode(nonce + cipher_username).decode("ascii")
                            cipher_password = AESGCM(key).encrypt(nonce, password_add.encode("utf-8"), None)
                            blob_password = base64.b64encode(nonce + cipher_password).decode("ascii")

                            add_account_db(username, password, blob_service, blob_username, blob_password, salt)

                        service_update = credentials.get("service_update")
                        username_update = credentials.get("username_update")
                        password_update = credentials.get("password_update")
                        account_to_update = credentials.get("account_to_update")
                        if service_update and username_update and password_update and account_to_update:
                            #salt = os.urandom(16)
                            salt = os.urandom(16)
                            kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024)
                            key = kdf.derive(bytes(password, encoding="UTF-8"))  # 32 bytes = AES-256 key

                            cipher_service = AESGCM(key).encrypt(nonce, service_update.encode("utf-8"), None)
                            blob_service = base64.b64encode(nonce + cipher_service).decode("ascii")
                            cipher_username = AESGCM(key).encrypt(nonce, username_update.encode("utf-8"), None)
                            blob_username = base64.b64encode(nonce + cipher_username).decode("ascii")
                            cipher_password = AESGCM(key).encrypt(nonce, password_update.encode("utf-8"), None)
                            blob_password = base64.b64encode(nonce + cipher_password).decode("ascii")

                            update_account_db(username, password, blob_service, blob_username, blob_password, account_to_update, salt)

                        account_delete = credentials.get("account_delete")
                        if account_delete:
                            delete_account_db(username, password, account_delete)


                        cursor.execute("SELECT * FROM Accounts WHERE User_id=?", (uid,))
                        results = cursor.fetchall()
                        accounts = []
                        for entry in results:
                            account = []
                            salt = bytes(entry[4])
                            kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024)
                            if new_master_password:
                                password = new_master_password
                            key = kdf.derive(bytes(password, encoding="UTF-8"))  # 32 bytes = AES-256 key
                            data_service = base64.b64decode(entry[1])
                            data_username = base64.b64decode(entry[2])
                            data_password = base64.b64decode(entry[3])
                            nonce_service, ciphertext_service = data_service[:12], data_service[12:]
                            nonce_username, ciphertext_username = data_username[:12], data_username[12:]
                            nonce_password, ciphertext_password = data_password[:12], data_password[12:]

                            true_service = AESGCM(key).decrypt(nonce_service, ciphertext_service, None).decode("utf-8")
                            true_username = AESGCM(key).decrypt(nonce_username, ciphertext_username, None).decode("utf-8")
                            true_password = AESGCM(key).decrypt(nonce_password, ciphertext_password, None).decode("utf-8")

                            account.append(true_service)
                            account.append(true_username)
                            account.append(true_password)
                            account.append(entry[5])
                            accounts.append(account)
                            #data = base64.b64decode(token)
                            #nonce, ciphertext = data[:NONCE_SIZE], data[NONCE_SIZE:]
                            #return AESGCM(key).decrypt(nonce, ciphertext, aad).decode("utf-8")

                        return render_template("accounts.html", accounts=accounts)
                    failed_login = "Invalid username or password."
                    return render_template("login.html", failure=failed_login)
        return render_template("login.html", failure="Enter valid master username and password.")


    #This is not actually used. I was stupid and did everything in the login section.
    @app.route("/", methods=['GET'])
    def index():
        db = get_db()
        if request.method == "GET":
            cursor = db.cursor()


            #Below is old code so I don't forget.'
            #cursor.execute("SELECT * FROM Tooted")
            #tooted = cursor.fetchall()
            #try:
            #    valik = request.args
            #except:
            #    valik = False
            #if valik != False:

        #if request.method == "DELETE":
        #    deleteable = request.form
        #    print(deleteable)
        return render_template("index.html")

    @app.after_request
    def security_headers(response):
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response



    return app
    #if __name__ == "__main__":
    #    app.run()
