# Releasing

1. Set `project.version` in [pyproject.toml](pyproject.toml) to an unused PyPI version. Confirm that [the test workflow](.github/workflows/test.yml) passes on the public `main` commit you plan to release.
2. Configure [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/adding-a-publisher/) for `cloud-idaas-akless-aws-adapter` with owner `cloud-idaas`, repository `idaas-python-akless-aws-adapter`, workflow `publish.yml`, and environment `pypi`. For a new PyPI project, [create a pending publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/).
3. Push an annotated tag named `v<project.version>` on that commit. The [publish workflow](.github/workflows/publish.yml) reruns the tests, builds and checks the distributions, and verifies wheel installation before uploading to PyPI.
4. After the publish job succeeds, install the exact version from PyPI in a clean environment and run `python -m pip check`.
