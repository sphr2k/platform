# platformctl für das Homelab

**Zielschnittstelle, noch nicht vollständig implementiert.** Die installierte
Version zeigt ihre verfügbaren Befehle mit `platformctl --help`. Der bestehende
Aufruf `platformctl plan gitops` erhält beispielsweise künftig die Form
`platformctl homelab plan gitops`.

## Umfang

Alle Befehle in der Tabelle beginnen mit `platformctl homelab`. Namen, Rollen,
Clusterziel und GitOps-Ziel kommen aus der `platform.yaml` der Umgebung.
Die Auswahl der Dienste ergibt sich aus den Kluctl-Deployments.

| Befehl | Wirkung |
| --- | --- |
| `get nodes`, `describe node NAME` | Inventar überblicken oder den Zustand eines Rechners prüfen, auch vor seinem Beitritt. |
| `prepare media NAME` | Passendes Installationsmedium beziehen, verifizieren und die Erstkonfiguration lokal vorbereiten. |
| `plan node NAME`, `apply node NAME` | Ersteinrichtung, Clusterbeitritt oder spätere Konfigurationsänderungen prüfen und idempotent durchführen. OS- und Kubernetes-Updates laufen separat. |
| `describe cluster` | Zustand des Clusters und Übergabe an Argo CD prüfen. |
| `plan cluster`, `apply cluster` | Ersteinrichtung von Cilium und Argo CD bis zur Root-Application planen bzw. durchführen. Nach der Übergabe prüfen beide Befehle nur noch den Zustand. |
| `kubeconfig` | Lokalen Zugang unabhängig vom Bootstrap einrichten. |
| `plan gitops [--output VERZEICHNIS]` | Lokal rendern, validieren und vergleichen. Optional die gerenderten Manifeste exportieren. |
| `apply gitops [--yes]` | Lokale Änderungen prüfen und nach Bestätigung direkt im GitOps-Repository veröffentlichen. |

## Grenzen der Operationen

`plan` prüft den Sollzustand und zeigt ausstehende Änderungen. Das optionale
Ausgabeverzeichnis für Manifeste liegt lokal. `apply` führt die Änderungen
für genau die gewählte Ressource aus. Wiederholungen berücksichtigen den
bereits erreichten Zustand.

`prepare media` wählt das passende Medium anhand des Inventars. Der Befehl
bereitet die Dateien lokal vor. Das Schreiben auf den Zieldatenträger
bleibt ein eigener Schritt.

`apply cluster` ermittelt die Control Plane aus dem Inventar. Vor der
Übergabe verwendet es die Startmanifeste eines geprüften, veröffentlichten
GitOps-Stands. Es veröffentlicht keine lokalen Entwürfe. Nach der Übergabe
meldet es Abweichungen und überlässt die Synchronisation Argo CD.

## Änderungen an laufenden Nodes

Erfordert eine Konfigurationsänderung einen Neustart, meldet
`apply node NAME` den ausstehenden Neustart. Der Befehl startet einen
laufenden Node nie automatisch neu.

## Lokale GitOps-Iteration

`platformctl homelab plan gitops` und `platformctl homelab apply gitops`
werden direkt aufgerufen. Zum Prüfen und Veröffentlichen genügt die CLI.

Beide Befehle berücksichtigen lokale Änderungen vor dem Commit. Sie vergleichen
die gerenderten Manifeste mit dem veröffentlichten Stand des konfigurierten
GitOps-Branches. Bei Änderungen bieten sie interaktiv an, den vollständigen
Diff im Editor zu öffnen. Die Vorschau umfasst neue, geänderte und gelöschte
Dateien. Ohne Änderungen entfallen Editor, Rückfragen und Push.

Die CLI stellt die Änderungen in einem temporären Git-Arbeitsverzeichnis im Index
bereit. Die bisherige VS-Code-Ansicht bleibt verfügbar. Über `$EDITOR`
lässt sich ein anderer Editor für den Diff wählen. Das Arbeitsverzeichnis bleibt
bis zum Abschluss der Prüfung oder Veröffentlichung bestehen. Danach entfernt
es die CLI.

`plan` veröffentlicht nie. `apply` rendert einmal und bietet nach der
optionalen Vorschau eine separate Ja/Nein-Auswahl zur Veröffentlichung an.
Das Schließen des Editors erteilt keine Zustimmung. Bei Nein oder Abbruch
bleiben Commit und Push aus. `apply gitops --yes` überspringt die
Editor-Vorschau und die Bestätigungsfrage.

Mit Ja oder `--yes` veröffentlicht die CLI genau den geprüften Stand.
Hat sich die vorbereitete Ausgabe oder die Zielrevision geändert, bricht
sie ab.

Die Veröffentlichung erfordert keinen CI-Lauf. Argo CD übernimmt den Sync.
Der lokale Befehl schreibt keine gerenderten Ressourcen direkt in die API.

## Umstellung

Die bisherige CLI-Oberfläche entfällt, sobald alle benötigten Funktionen
und ihre Aufrufer migriert sind. Das schließt die Befehle in bereits
ausgelieferten Images und die lokalen mise-Tasks ein. Dauerhafte
Kompatibilitätsaliase sind nicht vorgesehen.
