# Run it on GitLab

[Back to the README](../README.md)

The same tool runs as a GitLab pipeline. Code, scan results and the report then stay inside your own GitLab.

1. Create a new project in the GitLab group you want to scan and put this tool in it (for example: download this repository as a zip, then push it). The file `.gitlab-ci.yml` in the root is the pipeline.
2. Create a token that can read the projects: in the group, **Settings > Access tokens**, role **Reporter**, scopes `read_api` and `read_repository`, short expiry. Save it in the new project as CI/CD variable `CBOM_GITLAB_TOKEN` (**Settings > CI/CD > Variables**, tick **Masked**). The report warns when a token has more rights than needed.
3. Go to **Build > Pipelines > Run pipeline**. Choose `own` and, if you like, type the domains of your endpoints in `CBOM_DOMAINS`. Set `CBOM_PREVIEW` to `true` for a first run that only lists what would be scanned. Click **Run pipeline**.
4. When the job is done, open it and click **Download** (or **Browse**) under **Job artifacts** on the right. Unzip and open `report.html`.

What it scans on GitLab:

- **Every project in the group** the tool lives in, including subgroups (`gitlab_groups: [auto]`). Each project becomes an application in the report, with its maintainers as owner (or the owners in `CODEOWNERS`).
- **Code, configuration, keys and certificates** in every project, and **Terraform** AWS load balancer listeners with whether hybrid post-quantum key exchange is on.
- **Endpoints** of the domains you give. The scan runs on the GitLab runner, so internal hostnames that the runner can reach (for example inside AWS) can be scanned too: add them under `targets` in `config/own/scope.yaml`.

To scan one subgroup only, set `gitlab_groups: [mycompany/payments]` in `config/own/scope.yaml`. A self-hosted GitLab is detected automatically. The runner must be able to run Docker (docker-in-docker); the runners on gitlab.com can.
