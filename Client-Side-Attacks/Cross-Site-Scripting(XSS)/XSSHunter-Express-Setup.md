# XSSHunter-Express Setup

This guide walks you through installing and configuring **XSSHunter-Express**, a tool for monitoring Blind XSS payload executions.

## Prepare the Hostname and System

- Edit the system hostname:

```bash
sudo vim /etc/hostname
```

Change it to your desired hostname, e.g.:

```text
xssht.armour.local
```

- Update your system package lists:

```bash
sudo apt update
```

- (Optional) Check existing Docker containers and packages:

```bash
sudo netstat -nltup | grep docker
```

```bash
dpkg -l | grep -i docker
```

## Install Docker and Docker Compose

- Install Docker and related packages:

```bash
sudo apt install docker.io docker-compose
```

- Enable and start Docker service:

```bash
sudo systemctl enable docker
```

```bash
sudo systemctl restart docker
```

```bash
sudo systemctl status docker
```

- Confirm Docker is running and listening on expected ports:

```bash
sudo netstat -nltup | grep docker
```

## Clone the XSSHunter-Express Repository

- Navigate to `/opt` or your preferred directory:

```bash
cd /opt
```

- Clone the repo and enter the directory:

```bash
sudo git clone https://github.com/mandatoryprogrammer/xsshunter-express.git
```

```bash
cd xsshunter-express
```

## Configure `docker-compose.yml`

- Open and edit the `docker-compose.yml` file:

```bash
sudo vim docker-compose.yml
```

- Key configuration environment variables:
    - **HOSTNAME:** Your server's hostname/domain (must point to this server's IP)
    - **SSL_CONTACT_EMAIL:** For Let's Encrypt certificate notifications
    - **MAX_PAYLOAD_UPLOAD_SIZE_MB:** Limits the size of captured XSS payloads
    - **CONTROL_PANEL_ENABLED:** `true` to enable web UI, `false` to disable for security
    - **SMTP_EMAIL_NOTIFICATIONS_ENABLED:** Enable email alerts
    - **SMTP_HOST/PORT/USE_TLS:** Your SMTP mail server settings
    - **SMTP_USERNAME/PASSWORD:** Credentials for sending email
    - **SMTP_FROM_EMAIL:** Sender email for notifications
    - **SMTP_RECEIVER_EMAIL:** Recipient email for notifications
    - **DATABASE_USER/PASSWORD/NAME/HOST:** Postgres database credentials
- Volumes:
    - `./ssldata` - For SSL keys and certificates (auto-renewed)
    - `./payload-fire-images` - Where XSS payload screenshots are stored
    - `./postgres-db-data` - Persistent Postgres data storage
- Example snippet (replace with your details):

```yaml
environment:
  - HOSTNAME=xssht.armour.local
  - SSL_CONTACT_EMAIL=xssht@armour.local
  - MAX_PAYLOAD_UPLOAD_SIZE_MB=50
  - CONTROL_PANEL_ENABLED=true
  - SMTP_EMAIL_NOTIFICATIONS_ENABLED=true
  - SMTP_HOST=smtp.mail.yahoo.com
  - SMTP_PORT=465
  - SMTP_USE_TLS=true
  - SMTP_USERNAME=xsshtarmour@yahoo.com
  - SMTP_PASSWORD=your_email_password_here
  - SMTP_FROM_EMAIL=xsshtarmour@yahoo.com
  - SMTP_RECEIVER_EMAIL=xsshtarmour@yahoo.com
  - DATABASE_NAME=xsshtdbarmourlocal
  - DATABASE_USER=xsshterexpressarmour
  - DATABASE_PASSWORD=xsshunterexpressarmour123
  - DATABASE_HOST=postgresdb
```


## Start the Docker Services

- First, start the Postgres database container (with persistence):

```bash
sudo docker-compose up -d postgresdb
```

- Then start the XSSHunter-Express service:

```bash
sudo docker-compose up -d xsshunterexpress
```

- Check logs for troubleshooting:

```bash
sudo docker-compose logs -f xsshunterexpress
```

## Access the Web Control Panel

- Open your web browser and go to:

```text
https://xssht.armour.local
```

- If `CONTROL_PANEL_ENABLED` is `true`, you’ll have a UI dashboard for monitoring XSS payload callbacks.


## Tips \& Best Practices

- **Secure Your SMTP Credentials:** Avoid hardcoding passwords in your compose file in production. Use Docker secrets or environment files.
- **Firewall Configuration:** Ensure ports 80 and 443 are open to allow HTTP/HTTPS traffic.
- **SSL Management:** Let’s Encrypt SSL certificates will auto-renew as long as the hostname is correctly pointing to your server.
- **Database Security:** Change default Postgres passwords and avoid exposing the database to the public network.
- **Backups:** Regularly backup the `./postgres-db-data` and payload images folders.

This setup enables you to monitor Blind XSS payloads safely and efficiently, receive email notifications, and view payload metadata and screenshots via an easy-to-use control panel.

If you would like, I can help you generate a ready-to-use config file or assist with deployment scripts. Let me know!

## Related
- [[Blind-XSS]] — primary use: catching blind XSS callbacks
- [[Cross-Site-Scripting(XSS)]] — parent XSS technique overview
- [[Generic-XSS-Payloads]] — payloads pointing back to your collector
