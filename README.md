# Log Anomaly Detection

[![CI](https://github.com/amen9999/anomalydetect/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/amen9999/anomalydetect/actions/workflows/ci.yml)

A Django app that finds unusual messages in logs. A pre-trained BERT model turns each log into a vector, which is compared with the recent logs and checked by an Isolation Forest. Logs and anomalies are stored in Elasticsearch and explored in Kibana.

This was an academic team project. The code was rebuilt from the slides and screenshots of our April 2025 demo, and the tests check that it still gives the demo's scores.

![Django](https://img.shields.io/badge/Django-5.2-092E20?logo=django&logoColor=white)
![PyTorch](https://img.shields.io/badge/PyTorch-2.16-EE4C2C?logo=pytorch&logoColor=white)
![BERT](https://img.shields.io/badge/BERT-base--uncased-FFD21E?logo=huggingface&logoColor=black)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.10-F7931E?logo=scikitlearn&logoColor=white)
![Elasticsearch](https://img.shields.io/badge/Elasticsearch-9.5-005571?logo=elasticsearch&logoColor=white)
![Kibana](https://img.shields.io/badge/Kibana-9.5-005571?logo=kibana&logoColor=white)

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img alt="Logs come from the web page or a file and go through BERT. A live score and an Isolation Forest find the anomalies, which are stored in Elasticsearch and shown on the page and in Kibana." src="docs/images/architecture-light.svg">
</picture>

There are two ways to detect anomalies:

| | Live score | Isolation Forest |
|---|---|---|
| **When** | Each time a log is added on the page | When you run a command |
| **Compares with** | The last 10 logs, and a list of keywords | All the logs it was trained on (up to 10,000) |
| **Good at** | Clear errors, right away | Messages that look unlike the usual ones, even without a keyword |

## Demo

The screenshots in this README come from the original demo of April 2025. The page and the scores are the same in this version, except for small visual details.

![The web page after adding a log with two errors: a popup says that an anomaly was detected, with a score of 0.52](docs/images/demo-anomaly.png)

## How the live score works

```text
similarity part = 1 - average cosine similarity with the last 10 logs
score           = 0.4 x similarity part + 0.6 x keyword score
anomaly         = score > 0.3
```

- **Similarity:** each log is represented by the vector of BERT's `[CLS]` token.
- **Keywords:** the highest value found is kept, such as 1.0 for `critical`, 0.7 for `error` and 0.4 for `timeout`. Words like `successfully` or `recovered` mean the problem was handled, so the keyword score is 0.
- **First log:** there is nothing to compare it with, so only the keywords count.

These are the three logs of the demo, added in this order to an empty index:

| Log | Similarity part | Keywords | Score | Result |
|---|---|---|---|---|
| A successful login | none | 0.0 | 0.00 | Normal |
| An error, then "session successfully started" | 0.16 | 0.0 | 0.07 | Normal |
| Two errors that were not handled | 0.25 | 0.7 | 0.52 | **Anomaly** |

The terminal shows the full calculation for each log. This is the third one:

![The terminal output for the third log: similarity 0.75, keyword score 0.7, final score 0.52, anomaly true](docs/images/demo-score.png)

## Run it locally

You need Python 3.12 or 3.13, Docker, and a computer with at least 8 GB of RAM.

**1. Start Elasticsearch and Kibana:**

```bash
git clone https://github.com/amen9999/anomalydetect.git
cd anomalydetect
docker compose up -d
```

**2. Install the app:**

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env           # Windows: copy .env.example .env
```

Then replace the secret key in `.env`. The file explains how to generate one.

**3. Start it:**

```bash
python manage.py runserver
```

Open <http://localhost:8000> and add a log. The first one takes longer, because the BERT model (about 440 MB) is downloaded once.

## Use the Isolation Forest

`sample_data/` has two small files of made-up logs: 300 normal lines, and 12 new lines of which 5 are unusual.

```bash
python manage.py import_logs sample_data/normal_logs.log
python manage.py train_model
python manage.py import_logs sample_data/new_logs.log
python manage.py detect_anomalies
```

- `import_logs` stores each line of a file with its vector. Without a file name, it reads `django_logs.log`, where Django writes its own logs.
- `train_model` learns from the stored logs, without the ones already detected as anomalies.
- `detect_anomalies` checks the logs stored since the last training.

With the sample files, it finds 3 or 4 of the 5 unusual lines, depending on the other logs it was trained with.

## Explore in Kibana

Open <http://localhost:5601>, go to **Discover**, and create a data view for the `anomalies` index with `detection_time` as the time field. Do the same for `logs` with `timestamp`.

Each anomaly has its score, severity, detection time and method, and the id of the original log. In the original demo, the two indices held 800 logs and 320 anomalies:

![Kibana's index management page, with the anomalies and logs indices](docs/images/demo-kibana.png)

## Tests

```bash
python manage.py test
```

These tests are fast and need neither BERT nor Elasticsearch. To also run the full app with both, set `FULL_STACK_TESTS=1` first. GitHub Actions runs everything on each push, including the check of the demo's scores.

The code style is checked with Ruff: `pip install -r requirements-dev.txt`, then `ruff check .` and `ruff format .`

## Project structure

```text
anomaly_detection/          Django settings and URLs
logs/
├── detection/
│   ├── embeddings.py       turns a message into a BERT vector
│   ├── live_score.py       similarity and keyword score
│   └── isolation_forest.py trains, saves and uses the forest
├── management/commands/    import_logs, train_model, detect_anomalies
├── store.py                reads and writes the Elasticsearch indices
├── log_file.py             reads log files and their levels
├── views.py, forms.py      the page and the /add-log/ endpoint
├── templates/, static/     HTML, CSS and JavaScript of the page
└── tests/
sample_data/                made-up logs to try the Isolation Forest
docker-compose.yml          Elasticsearch and Kibana
.github/workflows/ci.yml    automatic checks
docs/images/                diagram and screenshots
```

## Limitations

- BERT is used as it is, without training it on logs.
- The keyword list is short and in English. A message with both an error and a word like `successfully` is treated as handled.
- The sample logs are made up, so the detection has not been measured on real production logs.
- There is no login, and Elasticsearch runs without security. The setup is for local use only.

## License

[MIT](LICENSE)
