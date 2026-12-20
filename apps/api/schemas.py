"""Pydantic v2 request and response schemas for the SENTINEL API."""

from typing import Any, Optional

from pydantic import BaseModel, Field


class RepositoryCreate(BaseModel):
    path: str = Field(..., min_length=1, max_length=1024)
    name: Optional[str] = Field(default=None, max_length=200)


class ScanCreateRequest(BaseModel):
    repository_id: str = Field(..., min_length=1, max_length=32)
    scope: str = Field(default="working_tree")
    include_history: bool = Field(default=False)
    max_commits: int = Field(default=500, ge=1, le=5000)
    include_ast: bool = Field(default=True)


class FindingStatusUpdateRequest(BaseModel):
    status: str = Field(..., min_length=1, max_length=32)
    reason: str = Field(default="", max_length=2000)
    reviewed_by: str = Field(default="", max_length=128)


class SettingUpdateRequest(BaseModel):
    value: Any
