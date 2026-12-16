//! Group (directory) operations on the singleton vault.
//!
//! Group rename/move is `O(subgroups)`: the store rewrites `full_prefix` on
//! group rows only and never reseals or rewrites secret rows, because content
//! AAD binds immutable ids rather than mutable paths.

use vaelguard_core::{
    GroupPrefix, Id, PathSegment, VaultGroup, VaultStore, slot_for_optional, validate_icon_id,
};

use super::{LocalVaultClient, now_micros};
use crate::error::ClientError;
use vaelguard_core::api::{CreateGroupDto, UpdateGroupDto};

impl LocalVaultClient {
    /// Create a group from a [`CreateGroupDto`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid name/slug/icon, missing parent, or DB failure.
    #[allow(clippy::single_match_else)]
    pub async fn create_group(&self, dto: CreateGroupDto) -> Result<VaultGroup, ClientError> {
        let _ = self.require_mk()?;
        let group_id = dto.id.unwrap_or_else(Id::now_v7);
        let slug_raw = dto.slug.as_deref().unwrap_or(dto.name.as_str());
        let slug = PathSegment::parse(slug_raw)
            .map_err(|_| ClientError::InvalidInput("invalid group slug"))?;
        if let Some(icon) = &dto.icon_id {
            validate_icon_id(icon).map_err(|_| ClientError::InvalidInput("invalid group icon"))?;
        }
        let (parent_id, parent_slot, full_prefix) = match dto.parent_id {
            Some(parent_id) => {
                let parent = self
                    .store
                    .get_group(self.scope_id, self.vault_id, parent_id)
                    .await?;
                let mut segs: Vec<PathSegment> = parent.full_prefix.segments().to_vec();
                segs.push(slug.clone());
                let prefix = GroupPrefix::from_segments(&segs).map_err(|_| {
                    ClientError::InvalidInput("group depth or prefix length exceeded")
                })?;
                (Some(parent_id), parent_id, prefix)
            }
            None => {
                let prefix = GroupPrefix::from_segments(std::slice::from_ref(&slug))
                    .map_err(|_| ClientError::InvalidInput("invalid group prefix"))?;
                (None, slot_for_optional(None), prefix)
            }
        };
        let now = now_micros()?;
        let group = VaultGroup {
            id: group_id,
            vault_id: self.vault_id,
            parent_id,
            parent_slot,
            name: dto.name.clone(),
            slug,
            icon_id: dto.icon_id.clone(),
            sort_order: dto.sort_order,
            full_prefix,
            created_at: now,
            updated_at: now,
            row_version: 1,
        };
        group.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "group.create",
            Some("group"),
            Some(group_id),
            now,
        );
        self.store
            .create_group(self.scope_id, &group, Some(audit))
            .await?;
        Ok(group)
    }

    /// Fetch a group by id.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_group(&self, group_id: Id) -> Result<VaultGroup, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_group(self.scope_id, self.vault_id, group_id)
            .await?)
    }

    /// Fetch a group by canonical `full_prefix` (point index seek).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_group_by_prefix(
        &self,
        prefix: &GroupPrefix,
    ) -> Result<VaultGroup, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_group_by_prefix(self.scope_id, self.vault_id, prefix)
            .await?)
    }

    /// List all groups in the singleton vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_groups(&self) -> Result<Vec<VaultGroup>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self.store.list_groups(self.scope_id, self.vault_id).await?)
    }

    /// Update a group from an [`UpdateGroupDto`] (CAS on `expected_row_version`).
    ///
    /// A `parent_id` patch performs an `O(subgroups)` move first; a `slug`
    /// change rewrites descendant prefixes in the store. Editing `name` alone
    /// preserves `slug`/`full_prefix`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, invalid input, or DB failure.
    pub async fn update_group(
        &self,
        group_id: Id,
        dto: UpdateGroupDto,
    ) -> Result<VaultGroup, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let mut expected = dto.expected_row_version;

        if let vaelguard_core::ParentIdPatch::Set(new_parent) = dto.parent_id {
            let audit = self.make_audit(
                Some(self.vault_id),
                "group.move",
                Some("group"),
                Some(group_id),
                now,
            );
            self.store
                .move_group(
                    self.scope_id,
                    self.vault_id,
                    group_id,
                    new_parent,
                    expected,
                    now,
                    Some(audit),
                )
                .await?;
            let moved = self.get_group(group_id).await?;
            expected = moved.row_version;
        }

        let mut group = self.get_group(group_id).await?;
        let mut changed = false;
        if let Some(name) = &dto.name {
            group.name = name.clone();
            changed = true;
        }
        if let Some(slug_raw) = &dto.slug {
            let slug = PathSegment::parse(slug_raw)
                .map_err(|_| ClientError::InvalidInput("invalid group slug"))?;
            if slug != group.slug {
                let mut segs: Vec<PathSegment> = group.full_prefix.segments().to_vec();
                if let Some(last) = segs.last_mut() {
                    *last = slug.clone();
                }
                group.full_prefix = GroupPrefix::from_segments(&segs)
                    .map_err(|_| ClientError::InvalidInput("invalid group prefix"))?;
                group.slug = slug;
                changed = true;
            }
        }
        if dto.icon_id.is_some() {
            if let Some(icon) = &dto.icon_id {
                validate_icon_id(icon)
                    .map_err(|_| ClientError::InvalidInput("invalid group icon"))?;
            }
            group.icon_id = dto.icon_id.clone();
            changed = true;
        }
        if let Some(sort_order) = dto.sort_order {
            group.sort_order = sort_order;
            changed = true;
        }
        if !changed {
            return Ok(group);
        }
        group.updated_at = now;
        group.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "group.update",
            Some("group"),
            Some(group_id),
            now,
        );
        self.store
            .update_group(self.scope_id, &group, expected, Some(audit))
            .await?;
        self.get_group(group_id).await
    }

    /// Move a group to a new parent (`None` = root) in `O(subgroups)` with zero
    /// secret reseals. Returns the new `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, cycle/depth violation, stale version, or DB failure.
    pub async fn move_group(
        &self,
        group_id: Id,
        new_parent_id: Option<Id>,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "group.move",
            Some("group"),
            Some(group_id),
            now,
        );
        Ok(self
            .store
            .move_group(
                self.scope_id,
                self.vault_id,
                group_id,
                new_parent_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Hard-delete an empty group; fails while it contains children/secrets.
    /// Returns the new `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, stale version, or DB failure.
    pub async fn delete_group(
        &self,
        group_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "group.delete",
            Some("group"),
            Some(group_id),
            now,
        );
        Ok(self
            .store
            .delete_group(
                self.scope_id,
                self.vault_id,
                group_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Reorder sibling groups under `parent_id` (`None` = root). Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn reorder_groups(
        &self,
        parent_id: Option<Id>,
        ordered_ids: &[Id],
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "group.reorder",
            Some("group"),
            ordered_ids.first().copied(),
            now,
        );
        Ok(self
            .store
            .reorder_groups(
                self.scope_id,
                self.vault_id,
                parent_id,
                ordered_ids,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Set or clear a group's icon without resealing any secret. Returns the updated group.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon, stale version, or DB failure.
    pub async fn set_group_icon(
        &self,
        group_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
    ) -> Result<VaultGroup, ClientError> {
        let _ = self.require_mk()?;
        if let Some(icon) = icon_id {
            validate_icon_id(icon).map_err(|_| ClientError::InvalidInput("invalid group icon"))?;
        }
        let mut group = self.get_group(group_id).await?;
        group.icon_id = icon_id.map(str::to_owned);
        let now = now_micros()?;
        group.updated_at = now;
        let audit = self.make_audit(
            Some(self.vault_id),
            "group.update",
            Some("group"),
            Some(group_id),
            now,
        );
        self.store
            .update_group(self.scope_id, &group, expected_row_version, Some(audit))
            .await?;
        self.get_group(group_id).await
    }
}
