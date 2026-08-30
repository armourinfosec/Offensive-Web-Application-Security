# API HTTP Methods Lab

## Overview

- This lab provides a simple REST API for learning:

	- GET

	- POST

	- PUT

	- PATCH

	- DELETE

	- HEAD

	- OPTIONS


### API Endpoint

```text
http://localhost:5000/api/users
```

---

## Project Structure

```text
api-lab/
├── app.py
├── requirements.txt
└── data.json
```

---

## Requirements

- Install:

```bash
pip install flask
```

---

## app.py

```bash
vim app.py
```

```python3
from flask import Flask, jsonify, request

app = Flask(__name__)

users = [
    {
        "id": 1,
        "name": "John",
        "role": "user"
    },
    {
        "id": 2,
        "name": "Alice",
        "role": "admin"
    }
]

@app.route("/")
def home():
    return {
        "message": "API Lab Running"
    }

# GET ALL USERS
@app.route("/api/users", methods=["GET"])
def get_users():
    return jsonify(users)

# GET SINGLE USER
@app.route("/api/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    for user in users:
        if user["id"] == user_id:
            return jsonify(user)

    return jsonify({"error": "User not found"}), 404

# CREATE USER
@app.route("/api/users", methods=["POST"])
def create_user():

    data = request.json

    new_user = {
        "id": len(users) + 1,
        "name": data["name"],
        "role": data.get("role", "user")
    }

    users.append(new_user)

    return jsonify(new_user), 201

# REPLACE USER
@app.route("/api/users/<int:user_id>", methods=["PUT"])
def replace_user(user_id):

    data = request.json

    for user in users:

        if user["id"] == user_id:

            user["name"] = data["name"]
            user["role"] = data["role"]

            return jsonify(user)

    return jsonify({"error": "User not found"}), 404

# PARTIAL UPDATE
@app.route("/api/users/<int:user_id>", methods=["PATCH"])
def update_user(user_id):

    data = request.json

    for user in users:

        if user["id"] == user_id:

            if "name" in data:
                user["name"] = data["name"]

            if "role" in data:
                user["role"] = data["role"]

            return jsonify(user)

    return jsonify({"error": "User not found"}), 404

# DELETE USER
@app.route("/api/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):

    global users

    users = [u for u in users if u["id"] != user_id]

    return "", 204

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )
```

---

## Run

```bash
python3 app.py
```

- Output:

```text
* Running on http://127.0.0.1:5000
```

---

## Testing Methods

### GET

```bash
curl http://localhost:5000/api/users
```

### GET User

```bash
curl http://localhost:5000/api/users/1
```

### POST

```bash
curl -X POST http://localhost:5000/api/users \
-H "Content-Type: application/json" \
-d '{
"name":"Bob",
"role":"user"
}'
```

---

### PUT

```bash
curl -X PUT http://localhost:5000/api/users/1 \
-H "Content-Type: application/json" \
-d '{
"name":"John Updated",
"role":"admin"
}'
```

---

### PATCH

```bash
curl -X PATCH http://localhost:5000/api/users/1 \
-H "Content-Type: application/json" \
-d '{
"role":"admin"
}'
```

---

### DELETE

```bash
curl -X DELETE http://localhost:5000/api/users/1
```

---

### HEAD

```bash
curl -I http://localhost:5000/api/users
```

- Example:

```http
HTTP/1.1 200 OK
Content-Type: application/json
```

---

### OPTIONS

```bash
curl -X OPTIONS \
http://localhost:5000/api/users -i
```

- Example:

```http
Allow: GET, POST, HEAD, OPTIONS
```

---

## Pentesting Exercises

### Method Enumeration

```bash
nmap --script http-methods localhost -p 5000
```

### Verb Tampering

```bash
curl -X TRACE http://localhost:5000
```

```bash
curl -X PUT http://localhost:5000/
```

### IDOR Testing

```bash
curl http://localhost:5000/api/users/1
curl http://localhost:5000/api/users/2
```

### Mass Assignment

```bash
curl -X PATCH http://localhost:5000/api/users/1 \
-H "Content-Type: application/json" \
-d '{
"role":"admin"
}'
```

### Unauthorized Deletion

```bash
curl -X DELETE \
http://localhost:5000/api/users/2
```

Observe that no authentication is required.  

This intentionally demonstrates common API security issues for training purposes.

## References

- [RFC 9110 §9 — HTTP Methods](https://www.rfc-editor.org/rfc/rfc9110.html#name-methods)
- [RFC 9110 §15 — Status Codes](https://www.rfc-editor.org/rfc/rfc9110.html#name-status-codes)
- [MDN — HTTP request methods](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods)
- [OWASP WSTG — 4.2.6 Test HTTP Methods (WSTG-CONF-06)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods)
- [OWASP API Security Top 10:2023 — API5 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)

---

## Related
- [[HTTP-(HyperText-Transfer-Protocol)]] — protocol fundamentals behind the lab
- [[HTTP-Methods-API-Endpoint-vs-Server-Level]] — endpoint vs server-level method handling
- [[Web-Application-Fundamentals]] — parent hub for web fundamentals
- [[Web-Application-Penetration-Test]] — using these methods in testing
