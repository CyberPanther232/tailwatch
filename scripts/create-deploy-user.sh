#!/bin/sh
# Create the service account the GitHub Actions deploy job logs in as.
# Run once on the Docker host, as root:
#
#   sudo sh create-deploy-user.sh [username] [app-directory]
#
# Defaults: user "deploy", directory /opt/tailwatch. Safe to run again.
#
# The account has no password and no SSH key: the only way in is Tailscale SSH,
# controlled by the tailnet policy. It is added to the "docker" group so it can
# run "docker compose"; note that docker group membership is equivalent to root
# on this machine.
set -eu

USER_NAME="${1:-deploy}"
APP_DIR="${2:-/opt/tailwatch}"

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this as root (sudo sh $0)." >&2
    exit 1
fi
if ! getent group docker >/dev/null; then
    echo "No 'docker' group found. Install Docker first." >&2
    exit 1
fi

if id "$USER_NAME" >/dev/null 2>&1; then
    echo "User $USER_NAME already exists."
else
    useradd --create-home --shell /bin/sh --comment "Tailwatch deploy" "$USER_NAME"
    echo "Created user $USER_NAME (password login disabled)."
fi
usermod -aG docker "$USER_NAME"

# The account owns the application directory, except data/, which the audit
# container writes as root.
mkdir -p "$APP_DIR/data"
find "$APP_DIR" -path "$APP_DIR/data" -prune -o -exec chown "$USER_NAME:" {} +
if [ -f "$APP_DIR/.env" ]; then
    chmod 600 "$APP_DIR/.env"
else
    echo "Reminder: create $APP_DIR/.env before the first deploy, then run:"
    echo "  chown $USER_NAME: $APP_DIR/.env && chmod 600 $APP_DIR/.env"
fi

command -v rsync >/dev/null || echo "Warning: rsync is not installed; the deploy job needs it."
command -v tailscale >/dev/null || echo "Warning: tailscale is not installed on this host."

cat <<EOF

Done. Next:
  1. Enable Tailscale SSH on this host:   tailscale set --ssh
  2. Allow the CI tag in the tailnet policy "ssh" section:
       { "action": "accept", "src": ["tag:ci"], "dst": ["<this host's tag>"], "users": ["$USER_NAME"] }
  3. In the GitHub repository set the variables
       DEPLOY_USER=$USER_NAME   DEPLOY_PATH=$APP_DIR   DEPLOY_HOST=<this host's tailnet name>
EOF
