# HashiCorp Vault Collection

This repository contains the `hashicorp.vault` Ansible Collection.

## Description

The primary purpose of this collection is to provide seamless integration between Ansible Automation Platform and HashiCorp Vault. It contains modules and plugins that support managing secrets, namespaces, authentication, and other Vault operations by using Ansible automation.

## Requirements

Some modules and plugins require external libraries. Please check the requirements for each plugin or module you use in the documentation to find out which requirements are needed.

### Ansible version compatibility
<!--start requires_ansible-->
Tested with the Ansible Core >= 2.16.0 versions.

<!--end requires_ansible-->

### Python version compatibility

Tested with the Python >= 3.10 versions.

## Included content
<!--start collection content-->
### Lookup plugins
Name | Description
--- | ---
[hashicorp.vault.kv1_secret_get](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/lookup/kv1_secret_get.py)|Look up KV1 secrets stored in HashiCorp Vault
[hashicorp.vault.kv2_secret_get](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/lookup/kv2_secret_get.py)|Look up KV2 secrets stored in HashiCorp Vault

<!--end collection content-->

### Modules

#### ACL & Authentication
Name | Description
--- | ---
[hashicorp.vault.acl_policy](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/acl_policy.py)|Manage HashiCorp Vault ACL policies
[hashicorp.vault.acl_policy_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/acl_policy_info.py)|List and read HashiCorp Vault ACL policies
[hashicorp.vault.auth_login](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/auth_login.py)|Authenticate to HashiCorp Vault
[hashicorp.vault.auth_token](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/auth_token.py)|Manage HashiCorp Vault tokens
[hashicorp.vault.auth_token_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/auth_token_info.py)|Retrieve information about a specific HashiCorp Vault token

#### Database Secrets Engine
Name | Description
--- | ---
[hashicorp.vault.database_connection](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_connection.py)|Manage database secrets engine connections in HashiCorp Vault
[hashicorp.vault.database_connection_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_connection_info.py)|List available connections or read configuration for a specific connection
[hashicorp.vault.database_credential_rotation](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_credential_rotation.py)|Rotate database credentials in HashiCorp Vault
[hashicorp.vault.database_dynamic_role_credentials](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_dynamic_role_credentials.py)|Generate credentials for a database dynamic role
[hashicorp.vault.database_role](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_role.py)|Manage HashiCorp Vault database dynamic roles
[hashicorp.vault.database_role_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_role_info.py)|List available dynamic roles or read configuration for a specific role
[hashicorp.vault.database_static_role](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_static_role.py)|Manage database static roles in HashiCorp Vault
[hashicorp.vault.database_static_role_credentials](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_static_role_credentials.py)|Read the credentials for a specific static role
[hashicorp.vault.database_static_role_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/database_static_role_info.py)|List available static roles or read the configuration for a specific static role

#### KV Secrets
Name | Description
--- | ---
[hashicorp.vault.kv1_secret](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/kv1_secret.py)|Manage HashiCorp Vault KV version 1 secrets
[hashicorp.vault.kv1_secret_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/kv1_secret_info.py)|Read HashiCorp Vault KV version 1 secrets
[hashicorp.vault.kv2_secret](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/kv2_secret.py)|Manage HashiCorp Vault KV version 2 secrets
[hashicorp.vault.kv2_secret_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/kv2_secret_info.py)|Read HashiCorp Vault KV version 2 secrets

#### PKI
Name | Description
--- | ---
[hashicorp.vault.pki_certificate](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/pki_certificate.py)|Issue, sign, or revoke HashiCorp Vault PKI certificates
[hashicorp.vault.pki_certificate_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/pki_certificate_info.py)|List and read HashiCorp Vault PKI certificates

#### Namespaces
Name | Description
--- | ---
[hashicorp.vault.vault_namespace](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/vault_namespace.py)|Manage HashiCorp Vault Enterprise namespaces
[hashicorp.vault.vault_namespace_info](https://github.com/ansible-collections/hashicorp.vault/blob/main/plugins/modules/vault_namespace_info.py)|List and read HashiCorp Vault Enterprise namespaces

### Event source plugins (Event-Driven Ansible)
Name | Description
--- | ---
[hashicorp.vault.vault_events](https://github.com/ansible-collections/hashicorp.vault/blob/main/extensions/eda/plugins/event_source/vault_events.py)|Subscribe to HashiCorp Vault events over WebSocket

## Installation

To install this collection from Automation Hub, the following needs to be added to `ansible.cfg`:

```ini
[galaxy]
server_list=automation_hub

[galaxy_server.automation_hub]
url=https://console.redhat.com/api/automation-hub/content/published/
auth_url=https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token
token=<SuperSecretToken>
```

To download contents from Automation Hub using `ansible-galaxy` CLI, you would need to generate and use an offline token.
If you already have a token, please ensure that it has not expired. Visit [Connect to Hub](https://console.redhat.com/ansible/automation-hub/token) to obtain the necessary token.


With this configured and Ansible Galaxy command-line tool installed, run the following command:

```bash
ansible-galaxy collection install hashicorp.vault
```

You can also include it in a `requirements.yml` file and install it via `ansible-galaxy collection install -r requirements.yml` using the format:

```yaml
collections:
  - name: hashicorp.vault
```

To upgrade the collection to the latest available version, run the following command:

```bash
ansible-galaxy collection install hashicorp.vault --upgrade
```

You can also install a specific version of the collection, for example, if you need to downgrade when something is broken in the latest version (please report an issue in this repository). Use the following syntax where `X.Y.Z` can be any [available version](https://galaxy.ansible.com/hashicorp/vault):

```bash
ansible-galaxy collection install hashicorp.vault:==X.Y.Z
```

See [Ansible Using Collections](https://docs.ansible.com/ansible/latest/user_guide/collections_using.html) for more details.

## Use Cases

Modules in this collection can be used for various operations on HashiCorp Vault.
Currently the collection supports:
- Managing KV1 and KV2 secrets in HashiCorp Vault (create, read, update, delete)
- Managing ACL policies in HashiCorp Vault
- Authentication and token management
- Managing database secrets engine connections, dynamic roles, and static roles
- Generating credentials for database dynamic and static roles
- Rotating database credentials
- Managing PKI certificates (issue, sign, revoke, read)
- Managing Vault Enterprise namespaces
- Subscribing to Vault events with Event-Driven Ansible (Enterprise or HCP)

## Event-Driven Ansible

The `hashicorp.vault.vault_events` event source subscribes to HashiCorp Vault's events API over WebSocket. This API requires Vault 1.16+ Enterprise or HCP Vault Dedicated. It is not available in Community Edition.

Install the event source Python dependencies in the Decision Environment used by `ansible-rulebook`:

```bash
pip install -r extensions/eda/requirements.txt
```

The required packages are `websockets` and `aiohttp`.

Example rulebooks live in `extensions/eda/rulebooks/`. Connection arguments match the rest of the collection (`url`, `token`, `role_id`, `secret_id`, `ca_cert`) and also accept the standalone plugin names as aliases (`vault_url`, `vault_token`, and so on). `VAULT_*` environment variables are used when an argument is omitted. TLS verification cannot be disabled; for a private CA set `ca_cert` (or `VAULT_CACERT`).

```yaml
sources:
  - hashicorp.vault.vault_events:
      url: "https://vault.example.com:8200"
      event_types:
        - "kv-v2/*"
```

Do not set `namespace` unless you are using Vault Enterprise or HCP. Sending a namespace header to Community Edition causes the subscribe call to fail.

The token used by the event source needs permission to subscribe:

```hcl
path "sys/events/subscribe/*" {
  capabilities = ["read"]
}
```

## Environment Variables

The collection supports environment variables for common connection and authentication parameters. This allows you to configure site-wide defaults and reduce repetition in playbooks.

### Supported Environment Variables

The following environment variables are supported across all modules and plugins:

| Environment Variable | Parameter | Description | Default |
|---------------------|-----------|-------------|---------|
| `VAULT_ADDR` | `url` | Vault server URL | (required) |
| `VAULT_TOKEN` | `token` | Authentication token | None |
| `VAULT_NAMESPACE` | `namespace` | Vault namespace | "admin" |
| `VAULT_AUTH_METHOD` | `auth_method` | Authentication method (token/approle) | "token" |
| `VAULT_APPROLE_ROLE_ID` | `role_id` | AppRole role ID | None |
| `VAULT_APPROLE_SECRET_ID` | `secret_id` | AppRole secret ID | None |
| `VAULT_APPROLE_PATH` | `vault_approle_path` | AppRole mount path | "approle" |
| `VAULT_CACERT` | `ca_cert` | CA certificate path | None |
| `VAULT_SKIP_VERIFY` | `tls_skip_verify` | Skip TLS verification | false |
| `VAULT_PROXIES` | `proxies` | Proxy configuration | None |
| `VAULT_TIMEOUT` | `timeout` | Request timeout (seconds) | None |
| `VAULT_RETRIES` | `retries` | Retry configuration | None |

The following environment variable is supported by KV and PKI modules/plugins only:

| Environment Variable | Parameter | Description | Default |
|---------------------|-----------|-------------|---------|
| `VAULT_ENGINE_MOUNT_POINT` | `engine_mount_point` | Secrets engine mount point | "secret" (KV), "pki" (PKI) |

> **Note:** `VAULT_ENGINE_MOUNT_POINT` is shared by KV and PKI modules/lookups, but each module type has a different default mount path (`secret` vs `pki`). Setting this variable globally works only when all tasks target the same engine mount. For playbooks that mix KV and PKI operations, set `engine_mount_point` (or `secret_mount_path`) on individual tasks instead of using a single global environment variable.

### Parameter Precedence

When both environment variables and module/plugin parameters are provided, **explicit parameters take precedence**:

1. Explicit module/plugin parameters (highest priority)
2. Environment variables
3. Default values (lowest priority)

### Example Usage

```yaml
# Set environment variables once
environment:
  VAULT_ADDR: "https://vault.example.com:8200"
  VAULT_TOKEN: "{{ vault_token }}"
  VAULT_NAMESPACE: "admin"
  VAULT_AUTH_METHOD: "token"
  VAULT_ENGINE_MOUNT_POINT: "secret"

# Use lookup with minimal parameters
- name: Read secret
  ansible.builtin.debug:
    msg: "{{ lookup('hashicorp.vault.kv2_secret_get', secret='myapp/config') }}"
```

## Testing

GitHub Actions workflows run tests for this collection. The CI uses a two-tier approach:

- **Tier 1 (All PRs)**: Linters, sanity tests, and unit tests run automatically
- **Tier 2 (Integration)**: Vault integration tests run automatically for internal PRs; external PRs require maintainer approval

### Running Tests Locally

**Linters:**
```bash
pip install -r requirements-linters.txt
tox -e linters
```

**Unit Tests:**
```bash
pip install -r test-requirements.txt
pytest tests/unit/
```

**Integration Tests:**

Integration tests require a Vault instance.

Copy the integration config template and fill in your Vault details:
```bash
cp tests/integration/integration_config.yml.template tests/integration/integration_config.yml
```

Add your Vault details:
```yaml
vault_url_from_int_config: "<VAULT_URL_HERE>"
vault_namespace_from_int_config: "<VAULT_NAMESPACE_HERE>" # example: admin/hashicorp-vault-integration-tests
vault_approle_role_id_from_int_config: "<VAULT_APPROLE_ROLE_ID_HERE>"
vault_approle_secret_id_from_int_config: "<VAULT_APPROLE_SECRET_ID_HERE>"
```

Run the tests:
```bash
ansible-test integration <target>
```

**EDA Event Source Integration Tests:**

The `vault_events` event source plugin has an integration test target at `tests/integration/targets/vault_events/`.
The `vault_events` target is not run automatically in CI.
Run it manually when working on `vault_events`.

The `vault_events` target requires `ansible-rulebook` as well as runtime dependencies `websockets` and `aiohttp`.

1. Install `ansible-rulebook`.

   ```bash
   pip install ansible-rulebook
   ```

1. Install other dependencies as follows:

   ```bash
   pip install -r extensions/eda/requirements.txt
   ```

1. Run the EDA integration tests.

   ```bash
   ansible-test integration vault_events
   ```

> The `vault_events` target checks for `ansible-rulebook` and skips if rulebook is not installed.
> Running `ansible-test integration` (all targets) without these dependencies present is safe.

**Using a Local Vault Instance:**

You can test changes using a local instance of HashiCorp Vault.

Follow this guide to start a local development server:
https://developer.hashicorp.com/vault/tutorials/get-started/setup

Prerequisites:

For running the integration tests locally, you need to:

1. Start a Vault **dev server**
2. Configure **AppRole authentication**
3. Retrieve the **`role_id`** and **`secret_id`**
4. Update `defaults/main.yml` in your integration tests with the required values:

```yaml
# Example values only — replace with real credentials
vault_url: "http://localhost:8200"
vault_namespace: "admin"
vault_approle_role_id: "xxxxxxxx-60da-6224-d270-xxxxxxxx"
vault_approle_secret_id: "xxxxxxxx-2458-14b9-b643-xxxxxxxx"
vault_resource_suffix: ansible-test
```

## Support

As Red Hat Ansible Certified Content, this collection is entitled to support through the Ansible Automation Platform (AAP) using the **Create issue** button on the top right corner. If a support case cannot be opened with Red Hat and the collection has been obtained either from Galaxy or GitHub, there may be community help available on the [Ansible Forum](https://forum.ansible.com/).


## Release Notes and Roadmap

See the [changelog](https://github.com/ansible-collections/hashicorp.vault/tree/main/CHANGELOG.rst).

<!-- Optional. Include the roadmap for this collection, and the proposed release/versioning strategy so users can anticipate the upgrade/update cycle. -->

## Related Information

<!-- List out where the user can find additional information, such as working group meeting times, slack/matrix channels, or documentation for the product this collection automates. At a minimum, link to: -->

- [Ansible collection development forum](https://forum.ansible.com/c/project/collection-development/27)
- [Ansible User guide](https://docs.ansible.com/ansible/devel/user_guide/index.html)
- [Ansible Developer guide](https://docs.ansible.com/ansible/devel/dev_guide/index.html)
- [Ansible Collections Checklist](https://docs.ansible.com/ansible/devel/community/collection_contributors/collection_requirements.html)
- [Ansible Community code of conduct](https://docs.ansible.com/ansible/devel/community/code_of_conduct.html)
- [The Bullhorn (the Ansible Contributor newsletter)](https://docs.ansible.com/ansible/devel/community/communication.html#the-bullhorn)
- [News for Maintainers](https://forum.ansible.com/tag/news-for-maintainers)

## License Information

GNU General Public License v3.0 or later.

See [LICENSE](https://www.gnu.org/licenses/gpl-3.0.txt) to see the full text.
