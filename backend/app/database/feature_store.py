from typing import Any

from app.database.repositories import FeatureRepository
from modules.infrastructure.features.schema import InfrastructureFeatures


def save_features(client: Any, analysis_id: str, features: InfrastructureFeatures) -> dict:
    """Feature'ları şema sürümüyle birlikte kaydeder (analiz başına tek kayıt; tekrar çalışırsa üzerine yazar)."""
    return FeatureRepository(client).upsert(analysis_id, features.schema_version, features.to_dict())
