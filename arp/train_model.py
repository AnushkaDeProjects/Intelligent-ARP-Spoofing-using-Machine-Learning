import pandas as pd
import joblib
import numpy as np
import os
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

csv_file = "custom_arp_dataset.csv"

if not os.path.exists(csv_file):
    print(f"[-] Error: '{csv_file}' not found. Run the collector first.")
    exit()

print(f"[*] Loading Custom Network Data from {csv_file}...")
df = pd.read_csv(csv_file)

# --- 1. Clean and Map Labels ---
print(f"[*] Total rows found: {len(df)}")
# The live monitor expects 1 for Attack and 0 for Normal
df['label_encoded'] = df['label'].map({'normal': 0, 'arp_spoofing': 1})

# Drop any accidental blank rows
df = df.dropna(subset=['label_encoded'])

# --- 2. Define Features ---
features = [
    "bidirectional_packets", 
    "bidirectional_duration_ms", 
    "bidirectional_mean_piat_ms", 
    "bidirectional_mean_ps"
]

X = df[features]
y = df['label_encoded']

# --- 3. Train/Test Split ---
# We use a 70/30 split to ensure the model has enough test data to prove its accuracy
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.30, random_state=42)
print(f"[*] Training on {len(X_train)} samples, testing on {len(X_test)} samples.")

# --- 4. Train the Brain ---
print("[*] Compiling the Random Forest Classifier...")
# We use max_depth=5 to keep the model lightweight and fast for real-time live sniffing
model = RandomForestClassifier(n_estimators=100, max_depth=5, random_state=42)
model.fit(X_train, y_train)

# --- 5. Evaluate Performance ---
predictions = model.predict(X_test)

print("\n" + "="*30)
print("   MODEL PERFORMANCE REPORT   ")
print("="*30)
print(classification_report(y_test, predictions, target_names=["Normal (0)", "Attack (1)"]))

print("\n[*] Confusion Matrix (Hits vs Misses):")
cm = confusion_matrix(y_test, predictions)
print(f"    True Normal:  {cm[0][0]} | False Alarms: {cm[0][1]}")
print(f"    Missed Hacks: {cm[1][0]} | Hacks Caught: {cm[1][1]}")

# --- 6. Feature Importance (Great for your presentation!) ---
print("\n[*] Feature Importance (What the AI cares about most):")
importances = pd.DataFrame({
    'Feature': features, 
    'Importance': np.round(model.feature_importances_ * 100, 2)
})
importances = importances.sort_values('Importance', ascending=False)
for index, row in importances.iterrows():
    print(f"    - {row['Feature']}: {row['Importance']}%")

# --- 7. Save the Model ---
joblib.dump(model, "arp_model.pkl")
print("\n[+] Success! Saved custom brain to 'arp_model.pkl'.")
print("[+] You are ready to run live_monitor.py!")