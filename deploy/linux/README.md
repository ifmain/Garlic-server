# Linux-сервер

## Сборка пакета для Debian и Ubuntu (amd64)

В корне репозитория, на Linux x64 с Rust, Python 3.10+ и пакетом `musl-tools`:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --target x86_64-unknown-linux-musl -p garlic-coordinator --bin garlic-server --bin garlic-auth
cargo build --locked --release --target x86_64-unknown-linux-musl -p garlic-registry --bin registry-snapshot
# Set the intended Debian package version before packaging, e.g. 0.9.24-1.
: "${GARLIC_DEB_VERSION:?set the Debian package version}"
python3 deploy/linux/package_deb.py target/x86_64-unknown-linux-musl/release \
  --version "$GARLIC_DEB_VERSION" --revision "$(git rev-parse HEAD)"
dpkg-deb --info "dist/garlic-server_${GARLIC_DEB_VERSION}_amd64.deb"
sudo apt install "./dist/garlic-server_${GARLIC_DEB_VERSION}_amd64.deb"
```

Пакет устанавливает `garlic-server`, `garlic-auth`, `registry-snapshot`, пользовательские юниты systemd и образцы настроек в `/usr/share/garlic-server/examples`. Службы запускает администратор после настройки.

Build and package using the same clean, pinned server checkout. The package
contains its source revision and hashes of the packaged binaries at
/usr/share/garlic-server/build-provenance.json. The adjacent
*.deb.manifest.json also records the package SHA-256 and size. Verify the pair
before transfer; identical repeats are allowed, but different content requires a
new version. The hashes bind the supplied binaries, not their compiler history:
only pass outputs built by the trusted release job from that revision. This
command does not sign, publish, or upload either file.

## Своя сеть

1. Создайте каталоги состояния и конфигурации для служебного пользователя. Возьмите за основу `entry.env.example` и `exit.env.example`. Замените пути `/home/garlic` и адреса `example.invalid` своими. Для systemd файлы настроек располагаются в `~/.config/garlic/{entry,exit}.env`.
2. Укажите свой сертификат TLS и закрытый ключ для каждой ноды. Для частного центра сертификации у серверов есть `GARLIC_CA_CERT`; для обычного Android-клиента используйте адрес с сертификатом от публично доверенного центра. Ограничьте доступ к закрытым ключам и файлам учётных записей служебным пользователем.
3. Для новой сети инициализируйте пустое хранилище командой `garlic-auth users init ПУТЬ_К_ACCOUNTS_JSON`. Административные операции и параметры первичной настройки определены в [garlic-auth](../../crates/coordinator/src/bin/garlic-auth.rs). Примеры полной инициализации тестовой сети находятся в [интеграционном тесте](../../tests/windows_module_reload.py).
4. Запустите выбранную роль с её переменными окружения. Для systemd используйте `systemctl --user start garlic-entry` или `systemctl --user start garlic-exit`. На клиенте укажите адрес своего сервера.

Для подписанных модулей издатель может встроить открытый Ed25519-ключ в свою клиентскую сборку через `GARLIC_PUBLISHER_KEY_B64` при вызове Cargo (32 байта в стандартном Base64). Без него клиент работает со встроенными протоколами; для отдельной сети также поддерживается локальный публичный ключ. Подробнее в [описании формата](../../docs/protocol-module.md).

## Выход TrustTunnel

Для роли выхода TrustTunnel скопируйте `/usr/share/garlic-server/examples/trusttunnel.env.example` в `~/.config/garlic/trusttunnel.env`. Укажите HTTPS-адрес службы авторизации, её доверенный CA и пути к сертификату и ключу выхода. После настройки запустите `systemctl --user enable --now garlic-trusttunnel.service`. Значение `GARLIC_TRUSTTUNNEL_BIND` определяет адрес и порт прослушивания.


## Первый администратор

На новой входной ноде, под её служебным пользователем и после создания каталогов, используйте пути из своего `entry.env`. Пример для Bash:

```bash
set -a
. ~/.config/garlic/entry.env
set +a
umask 077
garlic-auth keys init "$GARLIC_INFRA_KEYS_FILE" primary
garlic-auth users init "$GARLIC_AUTH_FILE"
read -rsp 'Пароль первого администратора: ' garlic_password; echo
printf '%s\n' "$garlic_password" | garlic-auth users add "$GARLIC_AUTH_FILE" admin --password-stdin
unset garlic_password
garlic-auth users role "$GARLIC_AUTH_FILE" admin admin
```

Команды `init` предназначены для первичного создания файлов. Храните собственные ключи и состояние учётных записей отдельно от репозитория. Настройте доверие между своими нодами перед подключением выхода.

Когда входная нода запущена с TLS, можно получить ключ для графического клиента с помощью CLI. На Linux он собирается командой `cargo build --locked --release -p garlic-client --features alpha --bin garlic-internal-network`. Установите адрес своей входной ноды в `GARLIC_CONTROL_URLS`, затем выполните:

```bash
export GARLIC_CONTROL_URLS=https://entry.example.invalid:8443  # замените своим адресом
read -rsp 'Пароль администратора: ' garlic_password; echo
printf '%s\n' "$garlic_password" | garlic-internal-network login "$GARLIC_CONTROL_URLS" admin --password-stdin
unset garlic_password
garlic-internal-network admin key admin
```

Полученный токен и адрес своей ноды введите в Garlic Alpha.


### Pairing clients with a private network CA

Use a DNS name you control for the initial connection. Serve the public network CA certificate in DER format at `https://<entry-host>/.well-known/garlic/ca.der` on port 443. That HTTPS virtual host needs a certificate trusted by the client before pairing, with a matching DNS name and its intermediate certificates. The Garlic API and exchange can continue using the private network CA on their existing port. A gateway with an already trusted API certificate works without a private CA download.

For example, convert the network CA's public certificate and serve that one file from the existing HTTPS virtual host:

```sh
install -d -m 0755 /var/lib/garlic-enrollment
openssl x509 -in network-ca.pem -outform DER -out /var/lib/garlic-enrollment/ca.der
chmod 0644 /var/lib/garlic-enrollment/ca.der
```

```nginx
location = /.well-known/garlic/ca.der {
    default_type application/pkix-cert;
    alias /var/lib/garlic-enrollment/ca.der;
}
```

First-time users should enter the enrollment host as their initial server. A fresh client that knows only a different gateway needs enrollment available on that gateway's host too. Existing profiles use the DNS entry node in the saved network directory or configured control routes. The enrollment GET carries no account or device token. Redirects are rejected. Once paired, clients keep the CA in the local profile and verify the gateway hostname and certificate on both the API and exchange paths. The CA does not enter the OS trust store. On an unknown issuer the client can fetch the public file again; keep the enrollment HTTPS certificate independently trusted during CA rotation.


### Restoring an inter-node Stunnel connection

Install the Garlic Debian package with apt so it resolves the stunnel4 dependency. As the Garlic service user, create ~/.config/garlic/stunnel with mode 0700. Restore the node certificate, private key and trusted CA from the owner's backup. Keep private keys at mode 0600. The archive's examples directory contains stunnel-entry.conf.example and stunnel-exit.conf.example. Use the template for the role on this node and save the rendered configuration as ~/.config/garlic/stunnel/PEER.conf, replacing PEER with the link name.

On the entry side, listen on loopback and set DESTINATION to the peer's TLS listener. On the exit side, bind the designated inter-node address and set DESTINATION to the intended local Garlic service. PEER_DNS_NAME is the DNS subject alternative name on the other node's certificate. Set all file paths to absolute paths. Each peer uses its own key. Once both peer configurations and credentials are restored, run systemctl --user daemon-reload and systemctl --user enable --now garlic-stunnel@PEER.service. Check traffic across the link before returning that node to service.

The t1-exit and t2-exit entry profiles can be managed through Garlic. Set GARLIC_STUNNEL_PROFILE to the local profile name in the coordinator environment. The coordinator can start and stop that specific user service.

To send TrustTunnel through Stunnel, include data and control sections in the entry and exit configurations. Bind both Stunnel listeners on the entry to loopback. Keep the inner TLS connection to the named exit intact. Set GARLIC_TRUST_FORWARD_DESTINATION=127.0.0.1:29445 in ~/.config/garlic/trust-forward-9445.env for data and GARLIC_TRUST_FORWARD_DESTINATION=127.0.0.1:29446 in ~/.config/garlic/trust-forward-8443.env for control. Start the two garlic-trust socket units after verifying both Stunnel sections.

## Восстановление публикации статусов серверов

На узле, у которого есть право записи в реестр подписок, установите `python3-boto3` и восстановите `~/garlic/registry` из закрытой резервной копии. Для публикации нужны `subscriptions.sqlite`, `snapshot-recipient.json`, `snapshot-signing.seed` и `s3-sync.json`. Оставьте ключи и данные доступными только служебному пользователю. Укажите эту базу в `GARLIC_SUBSCRIPTION_DB`.

Выполните `systemctl --user daemon-reload` и `systemctl --user start garlic-registry-sync.service`. Проверьте успешный запуск и наличие `node_status` в выданных клиентам разрешениях на скачивание. Если всё прошло, включите обновление минутным таймером `systemctl --user enable --now garlic-registry-sync.timer`. Последний зашифрованный статус копируется в `~/garlic/registry-backup/node-status.age`.
