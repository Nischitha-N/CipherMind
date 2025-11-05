# Caesar Cipher
def caesar_encrypt(text,shift):
    result=""
    for char in text:
        if char.isalpha():
            shift_base=65 if char.isupper() else 97
            result += chr((ord(char) - shift_base + shift)%26 +shift_base)
        else:
            result += char
    return result

def caesar_decrypt(ciphertext, shift):
    return caesar_encrypt(ciphertext, -shift)


plaintext = "HELLO WORLD"
shift = 3

ciphertext = caesar_encrypt(plaintext, shift)
print("Encrypted:", ciphertext)

decrypted = caesar_decrypt(ciphertext, shift)
print("Decrypted:", decrypted)
    





    # Vigenere Cipher
def vigenere_encrypt(plaintext, key):
    result = ""
    key = key.upper()
    key_index = 0

    for char in plaintext.upper():
        if char.isalpha():
            shift = ord(key[key_index]) - 65
            enc_char = chr(((ord(char) - 65 + shift) % 26) + 65)
            result += enc_char
            key_index = (key_index + 1) % len(key)
        else:
            result += char  
    return result


def vigenere_decrypt(ciphertext, key):
    result = ""
    key = key.upper()
    key_index = 0

    for char in ciphertext.upper():
        if char.isalpha():
            shift = ord(key[key_index]) - 65
            dec_char = chr(((ord(char) - 65 - shift + 26) % 26) + 65)
            result += dec_char
            key_index = (key_index + 1) % len(key)
        else:
            result += char
    return result



plaintext = "HELLO WORLD"
key = "KEY"
cipher = vigenere_encrypt(plaintext, key)
print("Encrypted:", cipher)
print("Decrypted:", vigenere_decrypt(cipher, key))






# Playfair Cipher

def generate_matrix(key):
    key = key.upper().replace("J", "I")
    matrix = []
    for ch in key:
        if ch not in matrix and ch.isalpha():
            matrix.append(ch)
    for ch in "ABCDEFGHIKLMNOPQRSTUVWXYZ":  # J excluded
        if ch not in matrix:
            matrix.append(ch)
    return [matrix[i:i+5] for i in range(0, 25, 5)]

def find_pos(matrix, ch):
    for i, row in enumerate(matrix):
        if ch in row:
            return i, row.index(ch)

def playfair_encrypt(plaintext, key):
    plaintext = plaintext.upper().replace("J", "I")
    matrix = generate_matrix(key)
    pairs = []
    i = 0
    
    filtered = [c for c in plaintext if c.isalpha()]

    while i < len(filtered):
        a = filtered[i]
        b = filtered[i+1] if i+1 < len(filtered) else 'X'
        if a == b:
            pairs.append((a, 'X'))
            i += 1
        else:
            pairs.append((a, b))
            i += 2

    result = ""
    for a, b in pairs:
        row1, col1 = find_pos(matrix, a)
        row2, col2 = find_pos(matrix, b)
        if row1 == row2:
            result += matrix[row1][(col1 + 1) % 5]
            result += matrix[row2][(col2 + 1) % 5]
        elif col1 == col2:
            result += matrix[(row1 + 1) % 5][col1]
            result += matrix[(row2 + 1) % 5][col2]
        else:
            result += matrix[row1][col2]
            result += matrix[row2][col1]
    return result


def playfair_decrypt(ciphertext, key):
    matrix = generate_matrix(key)
    result = ""
    # Only process letters
    filtered = [c for c in ciphertext if c.isalpha()]
    for i in range(0, len(filtered), 2):
        a, b = filtered[i], filtered[i+1]
        row1, col1 = find_pos(matrix, a)
        row2, col2 = find_pos(matrix, b)
        if row1 == row2:
            result += matrix[row1][(col1 - 1) % 5]
            result += matrix[row2][(col2 - 1) % 5]
        elif col1 == col2:
            result += matrix[(row1 - 1) % 5][col1]
            result += matrix[(row2 - 1) % 5][col2]
        else:
            result += matrix[row1][col2]
            result += matrix[row2][col1]
    return result



plaintext = "HIDE THE GOLD"
key = "MONARCHY"
cipher = playfair_encrypt(plaintext, key)
print("Encrypted:", cipher)
print("Decrypted:", playfair_decrypt(cipher, key))
















import math
import random
import pandas as pd
import numpy as np
from collections import Counter

# --- helper functions for metrics ---
def shannon_entropy(text):
    # text should be only letters; handle empty
    if not text:
        return 0.0
    counts = Counter(text)
    total = sum(counts.values())
    ent = 0.0
    for c in counts:
        p = counts[c] / total
        ent -= p * math.log2(p)
    return ent

def index_of_coincidence(text):
    # IoC = sum(n_i*(n_i-1)) / (N*(N-1))
    counts = Counter(text)
    N = sum(counts.values())
    if N <= 1:
        return 0.0
    num = sum(v * (v - 1) for v in counts.values())
    den = N * (N - 1)
    return num / den

def sanitize_letters(s):
    # Uppercase, replace J with I for Playfair compatibility, keep only A-Z
    s = s.upper().replace("J", "I")
    return ''.join(ch for ch in s if 'A' <= ch <= 'Z')

# --- candidate ciphers wrapper (use your implementations) ---
def encrypt_with_all(plaintext, caesar_shift=3, vigenere_key='KEY', playfair_key='MONARCHY'):
    p = sanitize_letters(plaintext)
    c_caesar = caesar_encrypt(p, caesar_shift)
    c_vigenere = vigenere_encrypt(p, vigenere_key)
    c_playfair = playfair_encrypt(p, playfair_key)
    return {
        'Caesar': sanitize_letters(c_caesar),
        'Vigenere': sanitize_letters(c_vigenere),
        'Playfair': sanitize_letters(c_playfair)
    }

# --- scoring function (entropy minus IoC) ---
def security_score(ciphertext, alpha=1.0):
    e = shannon_entropy(ciphertext)
    ioc = index_of_coincidence(ciphertext)
    return e - alpha * ioc

# Example: label selection for one plaintext
def choose_best_cipher_for_plaintext(plaintext, caesar_shift=3, vigenere_key='KEY', playfair_key='MONARCHY', alpha=1.0):
    ciphers = encrypt_with_all(plaintext, caesar_shift, vigenere_key, playfair_key)
    scores = {k: security_score(v, alpha=alpha) for k, v in ciphers.items()}
    best = max(scores.items(), key=lambda x: x[1])[0]
    return best, ciphers, scores

# --- Build dataset: for many plaintexts, choose best cipher ---
# texts is your list of plaintext strings
def build_labeled_dataset(texts, caesar_shifts=[3], vigenere_keys=['KEY'], playfair_keys=['MONARCHY'], alpha=1.0):
    rows = []
    for t in texts:
        # optionally try several variant keys/shifts and keep the best result among those
        best_overall = None
        best_label = None
        best_ciphertext = None
        # iterate over combinations (you can reduce combos for speed)
        for s in caesar_shifts:
            for vk in vigenere_keys:
                for pk in playfair_keys:
                    label, ciphers, scores = choose_best_cipher_for_plaintext(t, s, vk, pk, alpha=alpha)
                    if best_overall is None or scores[label] > best_overall:
                        best_overall = scores[label]
                        best_label = label
                        best_ciphertext = ciphers[label]
        rows.append({'plaintext': t, 'chosen_cipher': best_label, 'ciphertext': best_ciphertext})
    return pd.DataFrame(rows)

# Example usage:
# texts = [...]  # your 100 texts list
# df_labelled = build_labeled_dataset(texts, caesar_shifts=[3,7,13], vigenere_keys=['KEY','LOCK'], playfair_keys=['MONARCHY'])
# df_labelled.to_csv("labelled_cipher_choice_dataset.csv", index=False)















# Make sure you have a list of plaintexts
texts = [
    "HELLO WORLD",
    "SECRET MESSAGE",
    "CODE RED",
    "ACCESS GRANTED",
    "ACCESS DENIED",
       "TARGET LOCKED",
    "SYSTEM READY",
    "DATA SECURE",
    "MISSION STARTED",
    "UPLOAD FILES",
    "TRUST NO ONE",
    "SECURE LINE",
    "ALL CLEAR",
    "ENCRYPT THIS",
    "SEND HELP",
    "TOP SECRET",
    "MOVE OUT",
    "STAND BY",
    "CHECK STATUS",
    "LOCK DOOR",
    "OPEN FILE",
    "RUN PROGRAM",
    "SAVE DATA",
    "VERIFY CODE",
    "STOP ATTACK",
    "MEET AT NINE",
    "ATTACK AT DAWN",
    "KEEP THIS SECRET SAFE",
    "MISSION COMPLETE SUCCESSFULLY",
    "CONFIRM THE TARGET LOCATION",
    "REPORT TO BASE IMMEDIATELY",
    "EVACUATE THE AREA NOW",
    "BACKUP FILE CREATED SUCCESSFULLY",
    "CHECK THE CONNECTION STATUS",
    "RUN THE SECURITY SCAN",
    "UPLOAD THE ENCRYPTED DOCUMENT",
    "START THE ENCRYPTION PROCESS",
    "HIDE THE CONFIDENTIAL FILE",
    "PROTECT THE MAIN SERVER",
    "DECRYPT THE RECEIVED MESSAGE",
      "ACTIVATE THE DEFENSE SYSTEM",
    "RESTART THE COMPUTER SYSTEM",
    "SCAN THE NETWORK TRAFFIC",
    "CHECK THE FIREWALL STATUS",
    "GENERATE THE ENCRYPTION KEY",
    "SEND THE FINAL REPORT",
    "RUN THE BACKUP PROGRAM",
    "DELETE TEMPORARY FILES",
    "SECURE THE DATABASE CONNECTION",
    "MONITOR THE USER ACTIVITY",
    "UPDATE THE SECURITY PATCH",
    "VERIFY THE PASSWORD STRENGTH",
    "DOWNLOAD THE CONFIDENTIAL DATA",
    "INSTALL THE LATEST VERSION",
    "CONNECT TO SECURE NETWORK",
    "RESET THE ACCESS CODE",
    "RETRIEVE THE ENCRYPTED FILE",
    "CLOSE THE FIREWALL GATE",
    "SHUT DOWN THE SYSTEM",
    "RELOAD THE OPERATING SOFTWARE",
    "THE ENEMY HAS BEEN DETECTED NEAR THE BASE",
    "PLEASE ENCRYPT THE CONFIDENTIAL MESSAGE BEFORE SENDING",
    "WE NEED TO BACKUP ALL IMPORTANT FILES IMMEDIATELY",
    "AGENT FIVE REPORT TO HEADQUARTERS FOR FURTHER INSTRUCTIONS",
    "THE DATA TRANSMISSION FAILED DUE TO NETWORK INTERRUPTIONS",
    "REPEAT THE SIGNAL IF YOU CAN HEAR THIS MESSAGE",
    "MAKE SURE THE PASSWORD IS STRONG AND UNIQUE",
    "THE ENCRYPTION KEY MUST NEVER BE SHARED PUBLICLY",
    "OUR MISSION IS TO PROTECT THE DIGITAL INFRASTRUCTURE",
    "CHECK THE SERVER STATUS AND REPORT ANY ERRORS",
    "WE HAVE SUCCESSFULLY COMPLETED THE PRIMARY OBJECTIVE",
    "THE CONNECTION IS SECURE AND READY FOR TRANSFER",
    "SYSTEM WILL RESTART AFTER APPLYING THE LATEST UPDATE",
    "ALL FILES HAVE BEEN ENCRYPTED FOR SECURITY PURPOSES"
      "PLEASE VERIFY THAT THE BACKUP IS SUCCESSFULLY CREATED",
    "THE AGENT ARRIVED AT THE SAFE HOUSE ON TIME",
    "CONFIRM THE LOCATION OF THE TARGET BEFORE PROCEEDING",
    "UPDATE THE SOFTWARE TO PATCH KNOWN SECURITY VULNERABILITIES",
    "RECEIVE THE PACKAGE AND STORE IT IN A SAFE PLACE",
    "MEET ME AT THE USUAL LOCATION AFTER SUNSET",
    "THE ENCRYPTION SYSTEM HAS BEEN UPGRADED TO PROTECT AGAINST CYBER ATTACKS",
    "IN ORDER TO MAINTAIN SECURITY ALL USERS MUST CHANGE THEIR PASSWORDS EVERY NINETY DAYS",
    "IF THE MESSAGE IS INTERCEPTED DO NOT ATTEMPT TO DECRYPT IT WITHOUT AUTHORIZATION",
    "OUR TEAM IS WORKING ON IMPLEMENTING MULTI LAYER ENCRYPTION FOR SENSITIVE COMMUNICATIONS",
    "WHEN THE OPERATION IS COMPLETE ALL EVIDENCE SHOULD BE DESTROYED TO MAINTAIN CONFIDENTIALITY",
    "THE SERVER ROOM IS RESTRICTED TO AUTHORIZED PERSONNEL ONLY ACCESS MUST BE LOGGED AND MONITORED",
    "THE CIPHER ALGORITHMS USED IN THIS EXPERIMENT INCLUDE CAESAR VIGENERE AND PLAYFAIR ENCRYPTION METHODS",
    "BEFORE LAUNCHING THE FINAL VERSION OF THE PROGRAM ENSURE THAT ALL SECURITY CHECKS HAVE BEEN PASSED SUCCESSFULLY",
    "DATA INTEGRITY IS A CRITICAL ASPECT OF CYBER SECURITY AND MUST BE ENSURED THROUGHOUT THE PROCESS",
    "IN CASE OF A SECURITY BREACH IMMEDIATELY DISCONNECT FROM THE NETWORK AND INFORM THE ADMINISTRATOR",
    "OUR OBJECTIVE IS TO CREATE AN AUTOMATED SYSTEM THAT CAN DETECT AND ENCRYPT SENSITIVE INFORMATION",
    "ALL COMMUNICATION BETWEEN CLIENT AND SERVER SHOULD BE ENCRYPTED USING THE STRONGEST AVAILABLE CIPHER",
    "THE RESEARCH TEAM IS COMPARING DIFFERENT ENCRYPTION ALGORITHMS FOR SPEED AND RELIABILITY",
    "EVERY MESSAGE THAT CONTAINS CLASSIFIED INFORMATION SHOULD BE ENCRYPTED BEFORE TRANSMISSION",
    "AFTER THE DATA HAS BEEN ENCRYPTED IT SHOULD BE STORED IN A SECURE LOCATION TO PREVENT LEAKS",
    "WE MUST ENSURE THAT EVERY MEMBER OF THE TEAM UNDERSTANDS HOW TO HANDLE ENCRYPTED INFORMATION",
    "THIS DATASET WILL BE USED TO TRAIN A MACHINE LEARNING MODEL TO PREDICT CIPHER TYPES",
    "DO NOT SHARE YOUR ENCRYPTION KEYS OR PASSWORDS WITH ANYONE EVEN IF THEY CLAIM TO BE TRUSTED",
    "THE CYBER SECURITY DIVISION WILL CONDUCT AN AUDIT TO ENSURE ALL ENCRYPTION SYSTEMS ARE FUNCTIONING PROPERLY",
    "THE OPERATION WAS SUCCESSFUL THANKS TO THE STRONG SECURITY MEASURES IMPLEMENTED BY THE TECHNICAL TEAM",
    "MEET AT THE SAFE HOUSE",
    "SEND THE ENCRYPTED PACKAGE",
    "RUN THE SECURITY PROTOCOL",
    "VERIFY THE USER LOGIN DETAILS",
    "LOCK ALL EXIT POINTS IMMEDIATELY",
    "UPLOAD THE CONFIDENTIAL FILES",
    "BACKUP THE MAIN DATABASE NOW",
    "CHECK THE SURVEILLANCE FEEDS",
    "UPDATE THE ACCESS CONTROL LIST",
        "RESET THE ENCRYPTION KEYS",
    "MONITOR THE SYSTEM LOGS",
    "SHUT DOWN NON-ESSENTIAL SERVICES",
    "ENSURE ALL CONNECTIONS ARE SECURE",
    "GENERATE THE DAILY SECURITY REPORT",
    "ACTIVATE THE EMERGENCY PROTOCOL",
    "RESTART THE NETWORK ROUTERS",
    "VERIFY THE INTEGRITY OF FILES",
    "RUN A COMPLETE DIAGNOSTIC",
    "CHECK ALL SERVER TEMPERATURES",
    "UPLOAD THE LOGS TO CLOUD",
    "SECURE THE REMOTE TERMINALS",
    "CONFIRM RECEIPT OF MESSAGE",
    "ENABLE TWO FACTOR AUTHENTICATION",
    "PROTECT THE MAIN CONTROL ROOM",
    "DISABLE UNAUTHORIZED ACCOUNTS",
    "ALL EMPLOYEES MUST CHANGE THEIR PASSWORDS BEFORE THE END OF THE WEEK",
    "THE ENCRYPTED FILE MUST BE STORED IN A SECURE LOCATION AT ALL TIMES",
    "PLEASE ENSURE THAT ALL BACKUP SYSTEMS ARE FUNCTIONING CORRECTLY",
    "THE SECURITY TEAM WILL CONDUCT A FULL AUDIT OF NETWORK SYSTEMS",
    "ALL COMMUNICATIONS MUST BE ROUTED THROUGH THE SECURE CHANNELS ONLY",
    "THE DATA CENTER WILL BE UNDER MAINTENANCE FROM 10 PM TO 4 AM",
    "EVERY MESSAGE SENT MUST BE LOGGED FOR AUDIT PURPOSES",
    "ALL ACCESS CARDS MUST BE RETURNED TO THE SECURITY OFFICE",
    "THE SOFTWARE UPDATE WILL INCLUDE NEW ENCRYPTION MODULES",
    "PLEASE VERIFY THE SIGNATURES ON ALL RECEIVED DOCUMENTS",
    "THE SERVER MAINTENANCE WILL TEMPORARILY INTERRUPT NETWORK SERVICES",
    "ENSURE THAT NO UNAUTHORIZED PERSONNEL ENTERS THE SECURE AREA",
    "ALL LOGS MUST BE BACKED UP DAILY TO THE CENTRAL SERVER",
    "THE FIREWALL CONFIGURATION MUST BE REVIEWED AND UPDATED REGULARLY"
        "THE ENCRYPTION KEY MUST NEVER BE SHARED PUBLICLY",
    "OUR MISSION IS TO PROTECT THE DIGITAL INFRASTRUCTURE",
    "CHECK THE SERVER STATUS AND REPORT ANY ERRORS",
    "WE HAVE SUCCESSFULLY COMPLETED THE PRIMARY OBJECTIVE",
    "THE CONNECTION IS SECURE AND READY FOR TRANSFER",
    "SYSTEM WILL RESTART AFTER APPLYING THE LATEST UPDATE",
    "ALL FILES HAVE BEEN ENCRYPTED FOR SECURITY PURPOSES",
    "PLEASE VERIFY THAT THE BACKUP IS SUCCESSFULLY CREATED",
    "THE AGENT ARRIVED AT THE SAFE HOUSE ON TIME",
    "CONFIRM THE LOCATION OF THE TARGET BEFORE PROCEEDING",
    "UPDATE THE SOFTWARE TO PATCH KNOWN SECURITY VULNERABILITIES",
    "RECEIVE THE PACKAGE AND STORE IT IN A SAFE PLACE",
    "MEET ME AT THE USUAL LOCATION AFTER SUNSET",
    "THE ENCRYPTION SYSTEM HAS BEEN UPGRADED TO PROTECT AGAINST CYBER ATTACKS",
    "IN ORDER TO MAINTAIN SECURITY ALL USERS MUST CHANGE THEIR PASSWORDS EVERY NINETY DAYS",
    "IF THE MESSAGE IS INTERCEPTED DO NOT ATTEMPT TO DECRYPT IT WITHOUT AUTHORIZATION",
    "OUR TEAM IS WORKING ON IMPLEMENTING MULTI LAYER ENCRYPTION FOR SENSITIVE COMMUNICATIONS",
    "WHEN THE OPERATION IS COMPLETE ALL EVIDENCE SHOULD BE DESTROYED TO MAINTAIN CONFIDENTIALITY",
    "THE SERVER ROOM IS RESTRICTED TO AUTHORIZED PERSONNEL ONLY ACCESS MUST BE LOGGED AND MONITORED",
    "THE CIPHER ALGORITHMS USED IN THIS EXPERIMENT INCLUDE CAESAR VIGENERE AND PLAYFAIR ENCRYPTION METHODS",
    "BEFORE LAUNCHING THE FINAL VERSION OF THE PROGRAM ENSURE THAT ALL SECURITY CHECKS HAVE BEEN PASSED SUCCESSFULLY",
    "DATA INTEGRITY IS A CRITICAL ASPECT OF CYBER SECURITY AND MUST BE ENSURED THROUGHOUT THE PROCESS",
    "IN CASE OF A SECURITY BREACH IMMEDIATELY DISCONNECT FROM THE NETWORK AND INFORM THE ADMINISTRATOR",
    "OUR OBJECTIVE IS TO CREATE AN AUTOMATED SYSTEM THAT CAN DETECT AND ENCRYPT SENSITIVE INFORMATION",
    "ALL COMMUNICATION BETWEEN CLIENT AND SERVER SHOULD BE ENCRYPTED USING THE STRONGEST AVAILABLE CIPHER",
    "THE RESEARCH TEAM IS COMPARING DIFFERENT ENCRYPTION ALGORITHMS FOR SPEED AND RELIABILITY",
    "EVERY MESSAGE THAT CONTAINS CLASSIFIED INFORMATION SHOULD BE ENCRYPTED BEFORE TRANSMISSION",
    "AFTER THE DATA HAS BEEN ENCRYPTED IT SHOULD BE STORED IN A SECURE LOCATION TO PREVENT LEAKS",
    "WE MUST ENSURE THAT EVERY MEMBER OF THE TEAM UNDERSTANDS HOW TO HANDLE ENCRYPTED INFORMATION",
    "THIS DATASET WILL BE USED TO TRAIN A MACHINE LEARNING MODEL TO PREDICT CIPHER TYPES"
    "DO NOT SHARE YOUR ENCRYPTION KEYS OR PASSWORDS WITH ANYONE EVEN IF THEY CLAIM TO BE TRUSTED",
    "THE CYBER SECURITY DIVISION WILL CONDUCT AN AUDIT TO ENSURE ALL ENCRYPTION SYSTEMS ARE FUNCTIONING PROPERLY",
    "THE OPERATION WAS SUCCESSFUL THANKS TO THE STRONG SECURITY MEASURES IMPLEMENTED BY THE TECHNICAL TEAM",
    "MEET AT THE SAFE HOUSE",
    "SEND THE ENCRYPTED PACKAGE",
    "RUN THE SECURITY PROTOCOL",
    "VERIFY THE USER LOGIN DETAILS",
    "LOCK ALL EXIT POINTS IMMEDIATELY",
    "UPLOAD THE CONFIDENTIAL FILES",
    "BACKUP THE MAIN DATABASE NOW",
    "CHECK THE SURVEILLANCE FEEDS",
    "UPDATE THE ACCESS CONTROL LIST",
    "RESET THE ENCRYPTION KEYS",
    "MONITOR THE SYSTEM LOGS",
    "SHUT DOWN NON-ESSENTIAL SERVICES",
    "ENSURE ALL CONNECTIONS ARE SECURE",
    "GENERATE THE DAILY SECURITY REPORT",
    "ACTIVATE THE EMERGENCY PROTOCOL",
    "RESTART THE NETWORK ROUTERS",
    "VERIFY THE INTEGRITY OF FILES",
    "RUN A COMPLETE DIAGNOSTIC",
    "CHECK ALL SERVER TEMPERATURES",
    "UPLOAD THE LOGS TO CLOUD",
    "SECURE THE REMOTE TERMINALS",
    "CONFIRM RECEIPT OF MESSAGE",
    "ENABLE TWO FACTOR AUTHENTICATION",
    "PROTECT THE MAIN CONTROL ROOM",
    "DISABLE UNAUTHORIZED ACCOUNTS",
    "ALL EMPLOYEES MUST CHANGE THEIR PASSWORDS BEFORE THE END OF THE WEEK",
    "THE ENCRYPTED FILE MUST BE STORED IN A SECURE LOCATION AT ALL TIMES",
    "PLEASE ENSURE THAT ALL BACKUP SYSTEMS ARE FUNCTIONING CORRECTLY",
    "THE SECURITY TEAM WILL CONDUCT A FULL AUDIT OF NETWORK SYSTEMS",
    "ALL COMMUNICATIONS MUST BE ROUTED THROUGH THE SECURE CHANNELS ONLY",
    "THE DATA CENTER WILL BE UNDER MAINTENANCE FROM 10 PM TO 4 AM",
    "EVERY MESSAGE SENT MUST BE LOGGED FOR AUDIT PURPOSES",
    "ALL ACCESS CARDS MUST BE RETURNED TO THE SECURITY OFFICE",
    "THE SOFTWARE UPDATE WILL INCLUDE NEW ENCRYPTION MODULES",
    "PLEASE VERIFY THE SIGNATURES ON ALL RECEIVED DOCUMENTS",
    "THE SERVER MAINTENANCE WILL TEMPORARILY INTERRUPT NETWORK SERVICES",
    "ENSURE THAT NO UNAUTHORIZED PERSONNEL ENTERS THE SECURE AREA",
    "ALL LOGS MUST BE BACKED UP DAILY TO THE CENTRAL SERVER",
    "THE FIREWALL CONFIGURATION MUST BE REVIEWED AND UPDATED REGULARLY",
    "THE ENCRYPTION KEYS MUST NEVER BE SHARED VIA EMAIL",
    "CONFIRM THAT ALL PATCHES HAVE BEEN SUCCESSFULLY INSTALLED",
    "ALL USER ACCOUNTS MUST USE STRONG PASSWORDS WITH SPECIAL CHARACTERS",
    "PLEASE ENSURE THAT ENCRYPTED FILES ARE PROPERLY LABELED",
    "THE SURVEILLANCE CAMERA FEEDS MUST BE MONITORED CONTINUOUSLY",
    "ALL COMMUNICATION DEVICES MUST BE REGISTERED WITH THE SECURITY TEAM",
    "THE SYSTEM WILL LOG OUT INACTIVE USERS AFTER FIFTEEN MINUTES",
    "ALL EXTERNAL STORAGE DEVICES MUST BE SCANNED BEFORE USE",
    "PLEASE REPORT ANY SUSPICIOUS ACTIVITY TO THE SECURITY HEAD",
    "ENSURE THAT ALL ENCRYPTED MESSAGES ARE STORED IN THE DATABASE",
    "THE NETWORK TRAFFIC WILL BE MONITORED FOR ANOMALOUS BEHAVIORS",
    "THE DAILY BACKUP MUST BE VERIFIED FOR INTEGRITY AND COMPLETENESS",
    "ALL USERS MUST LOG OUT BEFORE THE END OF THE BUSINESS DAY",
    "THE SERVER ROOM IS MONITORED BY CCTV AND ACCESS CONTROL SYSTEMS",
    "ALL SOFTWARE INSTALLATIONS MUST BE APPROVED BY THE IT DEPARTMENT",
    "PLEASE ENSURE THAT ENCRYPTION KEYS ARE ROTATED PERIODICALLY",
    "THE FIREWALL RULES MUST BE AUDITED AND UPDATED AS REQUIRED",
    "ALL ENCRYPTED FILES MUST HAVE A BACKUP COPY STORED OFFSITE",
    "THE NETWORK CONNECTIONS MUST BE SECURED WITH VPN ACCESS",
    "ENSURE THAT ALL DATABASE TRANSACTIONS ARE LOGGED ACCURATELY",
    "ALL SENSITIVE DOCUMENTS MUST BE HANDLED IN ACCORDANCE WITH POLICY",
    "PLEASE CONFIRM THAT THE ENCRYPTION SYSTEM IS FULLY FUNCTIONAL"
]

# Generate the dataset with the best cipher chosen for each plaintext
df_labelled = build_labeled_dataset(
    texts,
    caesar_shifts=[3],
    vigenere_keys=['KEY'],
    playfair_keys=['MONARCHY'],
    alpha=1.0
)

# Save if you want
df_labelled.to_csv("labelled_cipher_choice_dataset.csv", index=False)

# Check columns
print(df_labelled.columns)
print(df_labelled.head())



















import numpy as np

def numeric_features_list(texts):
    feats = []
    for t in texts:
        t_clean = sanitize_letters(t)
        length = len(t_clean)
        ent = shannon_entropy(t_clean)
        vowel_ratio = sum(c in "AEIOU" for c in t_clean) / (length or 1)
        feats.append([length, ent, vowel_ratio])
    return np.array(feats)

numeric_features = numeric_features_list(df_labelled['plaintext'])



from sklearn.feature_extraction.text import CountVectorizer
from scipy.sparse import hstack

char_vec = CountVectorizer(analyzer='char', ngram_range=(2,4))
char_vec_features = char_vec.fit_transform(df_labelled['plaintext'])

# Combine numeric + n-gram features
X = hstack([char_vec_features, numeric_features])
y = df_labelled['chosen_cipher']



from sklearn.exceptions import UndefinedMetricWarning
import warnings
warnings.filterwarnings("ignore", category=UndefinedMetricWarning)
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)
model = RandomForestClassifier(n_estimators=200, random_state=42)
model.fit(X_train, y_train)

y_pred = model.predict(X_test)
print("Accuracy:", accuracy_score(y_test, y_pred))
print(classification_report(y_test, y_pred))
print(classification_report(y_test, y_pred, zero_division=0))


sample_texts = ["MEET AT MIDNIGHT", "SECURE THE SERVER", "SEND HELP NOW"]
sample_numeric = numeric_features_list(sample_texts)
sample_char_vec = char_vec.transform(sample_texts)
X_sample = hstack([sample_char_vec, sample_numeric])
preds = model.predict(X_sample)
print(list(zip(sample_texts, preds)))
