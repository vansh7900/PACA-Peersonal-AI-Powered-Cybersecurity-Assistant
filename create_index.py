import pandas as pd
from langchain_community.vectorstores import FAISS
from langchain_community.embeddings import HuggingFaceEmbeddings
from langchain_core.documents import Document
import os

DATA_PATH = "vulnerability_data.csv"
INDEX_PATH = "faiss_vulnerability_index"
EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"

# Load CSV
df = pd.read_csv(DATA_PATH)
df.columns = [c.lower() for c in df.columns]

documents = []

for _, row in df.iterrows():
    text = (
        f"Vulnerability ID: {row['cve_id']}\n"
        f"Description: {row['description']}\n"
        f"Risk: {row['severity']}\n"
        f"Mitigation: {row['mitigation']}\n"
    )
    documents.append(Document(page_content=text, metadata={"cve_id": row['cve_id']}))

# Embeddings
embeddings = HuggingFaceEmbeddings(model_name=EMBEDDING_MODEL_NAME)

# Build FAISS index with proper docstore
vectorstore = FAISS.from_documents(documents, embeddings)

# Save both index.faiss and index.pkl
vectorstore.save_local(INDEX_PATH)

print("✅ FAISS index + metadata saved successfully!")
print("Files generated:")
print(f"  - {INDEX_PATH}/index.faiss")
print(f"  - {INDEX_PATH}/index.pkl")
