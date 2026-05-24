# PhishGuard AI

PhishGuard AI adalah sistem deteksi URL phishing dan malware berbasis Machine Learning dengan pendekatan MLOps.

## Fitur

- Cek URL manual
- Prediksi kategori URL
- Risk score
- Confidence score
- Alasan URL mencurigakan
- Rekomendasi tindakan
- Batch upload CSV
- Dashboard monitoring

## Dataset

Dataset yang digunakan adalah Malicious URL Detection Dataset dengan kategori:

- benign
- phishing
- malware
- defacement

## Model

Model utama:

- Random Forest Classifier

Evaluasi menggunakan:

- Accuracy
- Precision
- Recall
- F1-score
- Confusion Matrix

## MLOps

Komponen MLOps yang digunakan:

- DVC untuk pipeline
- DVC DAG untuk visualisasi workflow
- MLflow untuk model tracking
- Streamlit untuk deployment aplikasi

## Cara Menjalankan Aplikasi

Install dependency:

```bash
pip install -r requirements.txt