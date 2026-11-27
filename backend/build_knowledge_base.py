"""
Run this ONCE before starting the server if chroma_db has not been built yet.
Ingests MITRE ATT&CK STIX JSON into the ChromaDB vector store.

Usage: python build_knowledge_base.py
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from rag_manager import rag_manager, MITRE_JSON

if __name__ == "__main__":
    print("=" * 50)
    print("CyberAI — MITRE ATT&CK Knowledge Base Builder")
    print("=" * 50)
    if rag_manager is None or rag_manager.db is None:
        print("[ERROR] RagManager failed to initialize.")
        sys.exit(1)

    count = rag_manager.db._collection.count()
    print(f"\nCurrent chunks in ChromaDB: {count}")
    if count == 0:
        if MITRE_JSON.exists():
            rag_manager.ingest_mitre_data()
            count = rag_manager.db._collection.count()
            print(f"Total chunks in DB after ingestion: {count}")
        else:
            print(f"[WARN] {MITRE_JSON} not found. Place enterprise-attack.json in backend/ first.")
    print("\nKnowledge base is ready.")
