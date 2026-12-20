
from pathlib import Path
import numpy as np
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.linear_model import LinearRegression
from sklearn.metrics import (
    accuracy_score,
    mean_absolute_error,
    mean_squared_error,
    r2_score
)

from MAIN import QUESTIONS, FEATURES
from  MAIN import risk_formula, level_from_score


# 1. Project paths

BASE = Path(__file__).resolve().parent

DATA = BASE / "data"
MODEL_DIR = BASE / "models"

MODEL_DIR.mkdir(exist_ok=True)

MODEL_PATH = MODEL_DIR / "risk_model.joblib"


# 2. Load dataset

print("Loading Dataset...")

files = []

for folder in [DATA / "raw", DATA, BASE]:

    if folder.exists():

        files.extend(folder.glob("Response*.csv"))
        files.extend(folder.glob("Response*.xlsx"))

if not files:
    raise FileNotFoundError(
        "Please place Response CSV or XLSX in data folder."
    )

file = files[0]

if file.suffix.lower() == ".csv":
    raw = pd.read_csv(file)

else:
    raw = pd.read_excel(file)

print("Dataset Loaded:", len(raw))


# 3. Data preprocessing

print("Preprocessing Data...")

real = pd.DataFrame()

for q in FEATURES:

    column = int(q[1:])

    real[q] = raw.iloc[:, column].map(
        QUESTIONS[q]["options"]
    )

real = real.dropna()
real = real.astype(int)

print("Real Records:", len(real))


# 4. Generate synthetic data

print("Generating Synthetic Data...")

np.random.seed(42)

synthetic = pd.DataFrame(
    np.random.randint(
        0, 4,
        size=(2000, len(FEATURES))
    ),
    columns=FEATURES
)

print("Synthetic Records:", len(synthetic))


# 5. Combine data

data = pd.concat(
    [real, synthetic],
    ignore_index=True
)

print("Total Records:", len(data))


# 6. Calculate risk scores

print("Calculating Risk Scores...")

data["risk_score"] = data.apply(
    lambda row: risk_formula(row.to_dict()),
    axis=1
)

noise = np.random.uniform(-2, 2, len(data))

data["risk_score"] = (
    data["risk_score"] + noise
).clip(0, 100)

data["risk_level"] = data["risk_score"].apply(
    level_from_score
)


# 7. Split dataset

X = data[FEATURES]

y = data["risk_score"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42
)

print("Training Records:", len(X_train))
print("Testing Records:", len(X_test))


# 8. Train Linear Regression

print("Training Linear Regression...")

model = LinearRegression()

model.fit(X_train, y_train)

print("Training Completed!")


# 9. Make predictions

predictions = model.predict(X_test)

predictions = np.clip(predictions, 0, 100)


# 10. Evaluate model

actual_levels = y_test.apply(
    level_from_score
)

predicted_levels = pd.Series(
    predictions
).apply(level_from_score)

accuracy = accuracy_score(
    actual_levels,
    predicted_levels
)

mae = mean_absolute_error(
    y_test,
    predictions
)

rmse = np.sqrt(
    mean_squared_error(
        y_test,
        predictions
    )
)

r2 = r2_score(
    y_test,
    predictions
)


# 11. Display results

print("\nLINEAR REGRESSION RESULTS")

print("Accuracy:", round(accuracy * 100, 2), "%")

print("MAE:", round(mae, 2))

print("RMSE:", round(rmse, 2))

print("R2 Score:", round(r2, 4))


# 12. Save trained model

joblib.dump(model, MODEL_PATH)

print("\nModel Saved Successfully!")

print("Location:", MODEL_PATH)

print("Training Completed Successfully!")
