import re
from urllib.parse import urlparse

import joblib
import pandas as pd
import streamlit as st


st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide"
)


@st.cache_resource
def load_model():
    model = joblib.load("models/phishguard_model.pkl")
    return model


model = load_model()


def extract_features(url):
    url = str(url)
    parsed = urlparse(url)
    domain = parsed.netloc

    features = {
        "url_length": len(url),
        "domain_length": len(domain),
        "path_length": len(parsed.path),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_question": url.count("?"),
        "num_equal": url.count("="),
        "num_at": url.count("@"),
        "num_and": url.count("&"),
        "num_percent": url.count("%"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_letters": sum(c.isalpha() for c in url),
        "has_https": 1 if url.startswith("https") else 0,
        "has_ip": 1 if re.search(r"\d+\.\d+\.\d+\.\d+", url) else 0,
        "has_login": 1 if "login" in url.lower() else 0,
        "has_verify": 1 if "verify" in url.lower() else 0,
        "has_bank": 1 if "bank" in url.lower() else 0,
        "has_account": 1 if "account" in url.lower() else 0,
        "has_secure": 1 if "secure" in url.lower() else 0,
        "has_update": 1 if "update" in url.lower() else 0,
        "has_free": 1 if "free" in url.lower() else 0,
        "has_paypal": 1 if "paypal" in url.lower() else 0,
    }

    return features


def generate_reasons(url, features):
    reasons = []

    if features["has_https"] == 0:
        reasons.append("URL tidak menggunakan HTTPS.")

    if features["url_length"] > 75:
        reasons.append("URL memiliki panjang yang cukup besar.")

    if features["has_ip"] == 1:
        reasons.append("URL mengandung alamat IP langsung.")

    if features["num_at"] > 0:
        reasons.append("URL mengandung simbol '@'.")

    if features["num_hyphens"] > 2:
        reasons.append("URL mengandung banyak tanda hubung '-'.")

    if features["num_digits"] > 5:
        reasons.append("URL mengandung banyak angka.")

    suspicious_words = []

    for word in [
        "login",
        "verify",
        "bank",
        "account",
        "secure",
        "update",
        "free",
        "paypal",
    ]:
        if word in url.lower():
            suspicious_words.append(word)

    if suspicious_words:
        reasons.append(
            "URL mengandung kata sensitif: "
            + ", ".join(suspicious_words)
            + "."
        )

    if len(reasons) == 0:
        reasons.append(
            "Tidak ditemukan indikator mencurigakan yang kuat berdasarkan fitur URL."
        )

    return reasons


def normalize_url(url):
    url = str(url).lower().strip()
    url = url.replace("https://", "")
    url = url.replace("http://", "")

    if url.startswith("www."):
        url = url[4:]

    url = url.split("?")[0]
    url = url.split("#")[0]
    url = url.rstrip("/")

    return url


def get_domain(url):
    normalized_url = normalize_url(url)
    domain = normalized_url.split("/")[0]
    return domain


def is_trusted_domain(url):
    domain = get_domain(url)

    trusted_domains = [
        "google.com",
        "youtube.com",
        "kompas.com",
        "detik.com",
        "wikipedia.org",
        "amikom.ac.id",
        "github.com",
        "facebook.com",
        "linkedin.com",
        "instagram.com",
        "twitter.com",
        "x.com",
        "microsoft.com",
        "apple.com",
        "openai.com",
        "kaggle.com",
        "streamlit.io",
        "streamlit.app",
    ]

    for trusted in trusted_domains:
        if domain == trusted or domain.endswith("." + trusted):
            return True

    return False


def final_decision(url, label, confidence, risk_score):
    trusted = is_trusted_domain(url)

    if trusted:
        return (
            "AMAN / DOMAIN TERPERCAYA",
            "success",
            95.0,
            "URL berasal dari domain terpercaya. Hasil model tetap ditampilkan sebagai bahan analisis.",
        )

    if label.lower() == "benign" and risk_score < 40:
        return (
            "AMAN",
            "success",
            max(confidence, 90.0),
            "URL diprediksi aman berdasarkan model dan risk score rendah.",
        )

    if label.lower() == "benign" and risk_score >= 40:
        return (
            "MENCURIGAKAN / PERLU VERIFIKASI",
            "warning",
            70.0,
            "Model memprediksi benign, tetapi risk score cukup tinggi sehingga perlu verifikasi manual.",
        )

    if label.lower() != "benign" and confidence < 70:
        return (
            "MENCURIGAKAN / PERLU VERIFIKASI",
            "warning",
            70.0,
            "Model mendeteksi pola mencurigakan, tetapi confidence masih rendah. Perlu verifikasi lebih lanjut.",
        )

    if label.lower() != "benign" and confidence >= 90:
        return (
            "BERBAHAYA",
            "error",
            max(confidence, 95.0),
            "URL terindikasi berbahaya berdasarkan model dengan confidence tinggi.",
        )

    return (
        "BERBAHAYA",
        "error",
        confidence,
        "URL terindikasi berbahaya berdasarkan model.",
    )


def predict_url(url):
    normalized_url = normalize_url(url)

    prediction = model.predict([normalized_url])[0]
    probabilities = model.predict_proba([normalized_url])[0]
    classes = model.classes_

    confidence = round(max(probabilities) * 100, 2)

    if "benign" in classes:
        benign_index = list(classes).index("benign")
        benign_probability = probabilities[benign_index]
        risk_score = round((1 - benign_probability) * 100, 2)
    else:
        risk_score = confidence

    raw_features = extract_features(url)
    reasons = generate_reasons(url, raw_features)

    decision, alert_type, decision_score, decision_note = final_decision(
        url,
        prediction,
        confidence,
        risk_score,
    )

    return (
        prediction,
        confidence,
        risk_score,
        reasons,
        decision,
        alert_type,
        decision_score,
        decision_note,
    )


if "history" not in st.session_state:
    st.session_state.history = []


st.sidebar.title("🛡️ PhishGuard AI")
st.sidebar.write("Sistem deteksi URL phishing, malware, dan defacement.")

menu = st.sidebar.radio(
    "Menu",
    [
        "Cek URL",
        "Batch Upload CSV",
        "Dashboard",
        "Tentang Proyek",
    ],
)


if menu == "Cek URL":
    st.title("🛡️ PhishGuard AI")
    st.subheader("Deteksi URL Phishing dan Malware Berbasis Machine Learning")

    st.info(
        "Catatan: Aplikasi ini adalah sistem pendukung keputusan berbasis machine learning. "
        "Hasil prediksi tidak bersifat mutlak dan tetap memerlukan verifikasi manual."
    )

    st.write(
        "Masukkan URL yang ingin diperiksa. Sistem akan memprediksi apakah URL termasuk aman, mencurigakan, atau berbahaya."
    )

    url_input = st.text_input(
        "Masukkan URL:",
        placeholder="Contoh: http://login-bank-verification-account.example.com",
    )

    if st.button("Cek URL"):
        if url_input.strip() == "":
            st.warning("Masukkan URL terlebih dahulu.")
        else:
            (
                label,
                confidence,
                risk_score,
                reasons,
                decision,
                alert_type,
                decision_score,
                decision_note,
            ) = predict_url(url_input)

            st.divider()
            st.subheader("Hasil Prediksi")

            col1, col2, col3 = st.columns(3)

            with col1:
                st.metric("Keputusan Sistem", decision)

            with col2:
                st.metric("Skor Keputusan", f"{decision_score}%")

            with col3:
                st.metric("Risk Score", f"{risk_score}/100")

            st.write("Prediksi Model:", label)
            st.write("Confidence Model:", f"{confidence}%")

            if alert_type == "success":
                st.success(decision_note)
            elif alert_type == "warning":
                st.warning(decision_note)
            else:
                st.error(decision_note)

            st.subheader("Alasan Analisis")
            for reason in reasons:
                st.write(f"- {reason}")

            st.subheader("Rekomendasi Tindakan")

            if decision.startswith("AMAN"):
                st.info(
                    "URL dapat diakses dengan tetap memperhatikan alamat domain. Pastikan domain tidak menyerupai situs palsu."
                )
            elif decision.startswith("MENCURIGAKAN"):
                st.warning(
                    "Periksa kembali sumber URL, domain resmi, dan jangan memasukkan data sensitif jika masih ragu."
                )
            else:
                st.warning(
                    "Jangan klik URL ini, jangan masukkan username/password, dan laporkan ke admin keamanan jika URL berasal dari email atau pesan mencurigakan."
                )

            st.session_state.history.append(
                {
                    "url": url_input,
                    "decision": decision,
                    "model_prediction": label,
                    "confidence_model": confidence,
                    "risk_score": risk_score,
                    "decision_score": decision_score,
                }
            )


elif menu == "Batch Upload CSV":
    st.title("📂 Batch Upload URL")
    st.write("Upload file CSV yang memiliki kolom bernama `url`.")

    uploaded_file = st.file_uploader("Upload file CSV", type=["csv"])

    if uploaded_file is not None:
        data = pd.read_csv(uploaded_file)

        st.subheader("Preview Dataset")
        st.dataframe(data.head())

        if "url" not in data.columns:
            st.error("File CSV harus memiliki kolom bernama `url`.")
        else:
            if st.button("Prediksi Semua URL"):
                results = []

                for url in data["url"]:
                    (
                        label,
                        confidence,
                        risk_score,
                        reasons,
                        decision,
                        alert_type,
                        decision_score,
                        decision_note,
                    ) = predict_url(url)

                    results.append(
                        {
                            "url": url,
                            "keputusan_sistem": decision,
                            "skor_keputusan": decision_score,
                            "prediksi_model": label,
                            "confidence_model": confidence,
                            "risk_score": risk_score,
                            "catatan": decision_note,
                            "alasan": "; ".join(reasons),
                        }
                    )

                result_df = pd.DataFrame(results)

                st.subheader("Hasil Prediksi Batch")
                st.dataframe(result_df)

                csv_result = result_df.to_csv(index=False).encode("utf-8")

                st.download_button(
                    label="Download Hasil Prediksi",
                    data=csv_result,
                    file_name="hasil_prediksi_phishguard.csv",
                    mime="text/csv",
                )

                st.session_state.history.extend(
                    [
                        {
                            "url": row["url"],
                            "decision": row["keputusan_sistem"],
                            "model_prediction": row["prediksi_model"],
                            "confidence_model": row["confidence_model"],
                            "risk_score": row["risk_score"],
                            "decision_score": row["skor_keputusan"],
                        }
                        for row in results
                    ]
                )


elif menu == "Dashboard":
    st.title("📊 Dashboard Monitoring URL")

    if len(st.session_state.history) == 0:
        st.info("Belum ada riwayat prediksi. Silakan cek URL terlebih dahulu.")
    else:
        history_df = pd.DataFrame(st.session_state.history)

        total_url = len(history_df)
        total_aman = len(
            history_df[history_df["decision"].str.startswith("AMAN")]
        )
        total_mencurigakan = len(
            history_df[history_df["decision"].str.startswith("MENCURIGAKAN")]
        )
        total_berbahaya = len(
            history_df[history_df["decision"].str.startswith("BERBAHAYA")]
        )

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Total URL Dicek", total_url)

        with col2:
            st.metric("URL Aman", total_aman)

        with col3:
            st.metric("URL Mencurigakan", total_mencurigakan)

        with col4:
            st.metric("URL Berbahaya", total_berbahaya)

        st.subheader("Distribusi Keputusan Sistem")
        st.bar_chart(history_df["decision"].value_counts())

        st.subheader("Distribusi Prediksi Model")
        st.bar_chart(history_df["model_prediction"].value_counts())

        st.subheader("Riwayat Prediksi")
        st.dataframe(history_df)


elif menu == "Tentang Proyek":
    st.title("ℹ️ Tentang Proyek")

    st.write(
        """
        **PhishGuard AI** adalah aplikasi deteksi URL berbahaya berbasis Machine Learning.
        Sistem ini digunakan untuk mengklasifikasikan URL ke dalam kategori seperti
        benign, phishing, malware, dan defacement.
        """
    )

    st.subheader("Tujuan")
    st.write(
        """
        Membantu pengguna mengenali URL mencurigakan sebelum diklik, sehingga dapat
        mengurangi risiko phishing, malware, pencurian data, dan serangan berbasis URL.
        """
    )

    st.subheader("Teknologi")
    st.write(
        """
        - Python
        - Scikit-learn
        - TF-IDF Character N-Gram
        - Logistic Regression
        - Streamlit
        - Joblib
        - DVC
        - MLflow
        - Google Colab
        - VS Code
        """
    )

    st.subheader("Catatan")
    st.warning(
        """
        Aplikasi ini merupakan sistem pendukung keputusan berbasis machine learning.
        Hasil prediksi tidak bersifat mutlak dan tidak menggantikan analisis keamanan profesional.
        Pengguna tetap perlu melakukan verifikasi manual, terutama untuk URL dari sumber tidak dikenal.
        """
    )