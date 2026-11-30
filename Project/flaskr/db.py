import sqlite3
import click
from flask import current_app, g
#import requests
import json
import re
import bcrypt
import time

import base64
import os

#Source https://ssojet.com/dev-guides/aes-256-in-python
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id





#Source https://www.geeksforgeeks.org/python/how-to-hash-passwords-in-python/
def hash_password(password):
    salt = bcrypt.gensalt()
    h = bcrypt.hashpw(bytes(password, encoding="UTF-8"), salt)
    return h

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(
            current_app.config['DATABASE'],
            detect_types=sqlite3.PARSE_DECLTYPES
        )
        g.db.row_factory = sqlite3.Row

    return g.db


def close_db(e=None):
    db = g.pop('db', None)

    if db is not None:
        db.close()

def add_user_db(username, password):
    db = get_db()
    cursor = db.cursor()
    h_password = hash_password(password)
    cursor.execute("INSERT INTO Users(Username, MPassword) VALUES(?, ?)", (username, h_password))
    db.commit()

def match_user_db(username, password):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM Users WHERE Username=?", (username,))
    result = cursor.fetchone()
    if result == None:
        time.sleep(4)
        return False
    if bcrypt.checkpw(bytes(password, encoding="UTF-8"), result[2]):
        return result[0]
    time.sleep(4)
    return False


def change_password_db(username, password, new_password, nonce):

    uid = match_user_db(username, password)
    if uid == False:
        return False
    db = get_db()
    cursor = db.cursor()
    h_password = hash_password(new_password)
    #cursor.execute("UPDATE Users SET MPassword=? WHERE User_id=?", (h_password, uid,))
    cursor.execute("SELECT * FROM Accounts WHERE User_id=?", (uid,))
    results = cursor.fetchall()
    for entry in results:
        salt = bytes(entry[4])
        kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024)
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

        salt_new = os.urandom(16)
        kdf = Argon2id(salt=salt_new, length=32, iterations=3, lanes=4, memory_cost=64 * 1024)
        key = kdf.derive(bytes(new_password, encoding="UTF-8"))  # 32 bytes = AES-256 key

        cipher_service = AESGCM(key).encrypt(nonce, true_service.encode("utf-8"), None)
        blob_service = base64.b64encode(nonce + cipher_service).decode("ascii")
        cipher_username = AESGCM(key).encrypt(nonce, true_username.encode("utf-8"), None)
        blob_username = base64.b64encode(nonce + cipher_username).decode("ascii")
        cipher_password = AESGCM(key).encrypt(nonce, true_password.encode("utf-8"), None)
        blob_password = base64.b64encode(nonce + cipher_password).decode("ascii")

        update_account_db(username, password, blob_service, blob_username, blob_password, entry[5], salt_new)
    cursor.execute("UPDATE Users SET MPassword=? WHERE User_id=?", (h_password, uid,))
    db.commit()


    #Need to update all account details due to master password change

def add_account_db(username, password, account_service, account_username, account_password, salt):

    uid = match_user_db(username, password)
    if uid == False:
        return False
    db = get_db()
    cursor = db.cursor()
    cursor.execute("INSERT INTO Accounts(User_id, Service, Username, Pass, Salt) VALUES(?, ?, ?, ?, ?)", (uid, account_service, account_username, account_password, salt,))
    db.commit()
    #Need to make it work with UID
    #cursor.execute("INSERT INTO Accounts(Username, MPassword) VALUES(?, ?)", (username, password))

def update_account_db(username, password, account_service, account_username, account_password, account_id, salt):

    uid = match_user_db(username, password)
    if uid == False:
        return False
    db = get_db()
    cursor = db.cursor()
    cursor.execute("UPDATE Accounts SET Service=?, Username=?, Pass=?, Salt=? WHERE User_id=? AND Account_id=?", (account_service, account_username, account_password, salt, uid, account_id,))
    db.commit()

def delete_account_db(username, password, account_id):
    uid = match_user_db(username, password)
    if uid == False:
        return False
    db = get_db()
    cursor = db.cursor()
    cursor.execute("DELETE FROM Accounts WHERE User_id=? AND Account_id=?", (uid, account_id,))
    db.commit()

    #Stuff to do.

def init_db():
    db = get_db()

    with current_app.open_resource('schema.sql') as f:
        db.executescript(f.read().decode('utf8'))
    cursor = db.cursor()

    add_user_db("Test", "Password")
    #add_account_db("Test", "Password", "A", "B", "C")
    #add_account_db("Test", "Password", "D", "B", "C")
    #update_account_db("Test", "Password", "D", "E", "F", "D")
    #Code below is SQL injection free.
    #Source https://stackoverflow.com/questions/29528511/python-sqlite3-sql-injection-vulnerable-code
    #cursor.execute("INSERT INTO Users(Username, MPassword) VALUES(?, ?)", (username, password))

@click.command('init-db')
def init_db_command():
    """Clear the existing data and create new tables."""
    init_db()
    click.echo('Initialized the database.')

def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)

#Alusena kasutanud: https://flask.palletsprojects.com/en/stable/tutorial/database/
