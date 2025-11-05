from flask import Flask, render_template, request
import pandas as pd
import numpy as np
from scipy.sparse import hstack, csr_matrix
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.ensemble import RandomForestClassifier
from model_train import (
    sanitize_letters, shannon_entropy,
    caesar_encrypt, vigenere_encrypt, playfair_encrypt,
    numeric_features_list
)

app = Flask(__name__)

# Load dataset and train model once
df_labelled = pd.read_csv("labelled_cipher_choice_dataset.csv")

# Numeric + char n-gram features
numeric_features = numeric_features_list(df_labelled['plaintext'])
numeric_features_sparse = csr_matrix(numeric_features)

char_vec = CountVectorizer(analyzer='char', ngram_range=(2,4))
char_vec_features = char_vec.fit_transform(df_labelled['plaintext'])

X = hstack([char_vec_features, numeric_features_sparse])
y = df_labelled['chosen_cipher']

model = RandomForestClassifier(n_estimators=200, random_state=42)
model.fit(X, y)


@app.route("/", methods=["GET", "POST"])
def index():
    prediction = None
    encrypted_text = None
    user_input = ""
    
    if request.method == "POST":
        user_input = request.form.get("plaintext", "")
        sample_numeric = numeric_features_list([user_input])
        sample_char_vec = char_vec.transform([user_input])
        X_sample = hstack([sample_char_vec, sample_numeric])
        prediction = model.predict(X_sample)[0]
        
        # Encrypt using the predicted cipher
        p = sanitize_letters(user_input)
        if prediction == "Caesar":
            encrypted_text = caesar_encrypt(p, shift=3)
        elif prediction == "Vigenere":
            encrypted_text = vigenere_encrypt(p, key="KEY")
        elif prediction == "Playfair":
            encrypted_text = playfair_encrypt(p, key="MONARCHY")
    
    return render_template("index.html",
                           prediction=prediction,
                           encrypted_text=encrypted_text,
                           user_input=user_input)


if __name__ == "__main__":
    app.run(debug=True)
