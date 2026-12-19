# platform

- Öffentliches Repository: niemals Zugangsdaten, private Account-IDs oder produktive Infrastruktur-Details committen.
- Builds, Tests und Supply-Chain-Signaturen laufen über wiederverwendbare Workflows aus `sphr2k/ci` (gepinnt auf Commit-SHA).
- Go-Builds und -Tests nicht lokal auf der Workstation ausführen, sondern immer in Run-Cloud-Sandboxes (`runcloud`) bzw. über die CI-Workflows.
- Änderungen über Topic-Branches und Pull Requests nach `main` übernehmen (Conventional Commit PR-Titel).
