import os
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score
from imblearn.over_sampling import SMOTE
import joblib

# --- Step 1: Locate the project directory ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# --- Step 2: Load the dataset ---
csv_path = os.path.join(BASE_DIR, "emails.csv")
if not os.path.exists(csv_path):
    raise FileNotFoundError(
        f"Dataset not found: {csv_path}\n"
        f"Please place 'emails.csv' in the project folder."
    )

df = pd.read_csv(csv_path)

# Expecting at least: 'label' column
required_cols = {"label"}
if not required_cols.issubset(df.columns):
    raise ValueError(f"CSV must contain at least these columns: {required_cols}")

# --- Step 3: Ensure subject, from, and body exist ---
for col in ["subject", "from", "body"]:
    if col in df.columns:
        df[col] = df[col].astype(str)
    else:
        df[col] = ""

# Combine into single text field
df["text"] = df["subject"] + " " + df["from"] + " " + df["body"]

# --- Step 4: Preprocess labels ---
df["label"] = df["label"].map({"phishing": 1, "legit": 0})
if df["label"].isnull().any():
    raise ValueError("Labels must be 'phishing' or 'legit' only.")

print(f"\n📊 Dataset size: {len(df)} samples")
print(df["label"].value_counts())

# Warn if dataset is too small
if len(df) < 50:
    print("\n⚠️ Warning: Dataset is very small. Model may not generalize well.")

# --- Step 5: Smart Split Dataset ---
num_samples = len(df)
num_classes = df["label"].nunique()

if num_samples < 10:
    # too small, use all data for train & test
    print("\n⚠️ Dataset is tiny. Using full dataset for both training and testing.")
    X_train, X_test, y_train, y_test = df["text"], df["text"], df["label"], df["label"]
else:
    # ensure test_size is at least = number of classes
    test_size = max(0.2, num_classes / num_samples)
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"], df["label"],
        test_size=test_size,
        random_state=42,
        stratify=df["label"]
    )
    print(f"\n✅ Using test_size={test_size:.2f} ({len(X_test)} samples for testing)")

# --- Step 6: Vectorize text ---
vectorizer = TfidfVectorizer(stop_words="english", lowercase=True, max_features=8000)

try:
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)
except ValueError as e:
    if "empty vocabulary" in str(e):
        print("\n⚠️ Empty vocabulary detected. Retrying without stop_words...")
        vectorizer = TfidfVectorizer(lowercase=True, max_features=8000)
        X_train_vec = vectorizer.fit_transform(X_train)
        X_test_vec = vectorizer.transform(X_test)
    else:
        raise

# --- Step 7: Balance dataset (SMOTE) ---
sm = SMOTE(random_state=42)
X_train_bal, y_train_bal = sm.fit_resample(X_train_vec, y_train)

print("\nClass distribution before SMOTE:")
print(pd.Series(y_train).value_counts())
print("\nClass distribution after SMOTE:")
print(pd.Series(y_train_bal).value_counts())

# --- Step 8: Train Random Forest model ---
model = RandomForestClassifier(
    n_estimators=300,
    max_depth=30,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1,
)
model.fit(X_train_bal, y_train_bal)

# --- Step 9: Evaluate model ---
y_proba = model.predict_proba(X_test_vec)[:, 1]
threshold = 0.85  # higher threshold reduces false positives
y_pred = (y_proba >= threshold).astype(int)

print("\nClassification Report:")
print(classification_report(y_test, y_pred, target_names=["legit", "phishing"]))
print("ROC-AUC:", roc_auc_score(y_test, y_proba))

# --- Step 10: Save model and vectorizer ---
model_dir = os.path.join(BASE_DIR, "model")
os.makedirs(model_dir, exist_ok=True)
joblib.dump(model, os.path.join(model_dir, "phishing_model.pkl"))
joblib.dump(vectorizer, os.path.join(model_dir, "vectorizer.pkl"))

print(f"\n✅ Model and vectorizer saved to: {model_dir}")
