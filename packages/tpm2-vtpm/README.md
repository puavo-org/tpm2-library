# tpm2-vtpm

`tpm2-vtpm` keeps TPM 2.0 object contexts and replay policies across program
invocations. `VtpmCache` maps virtual handles and object Names to records on
disk. It is not a TPM emulator. The caller runs the TPM commands, for example
with [`tpm2-device`](https://docs.rs/tpm2-device).

## Open a cache

Give `VtpmCache::new` a private, writable directory dedicated to the cache
and a map from Names to known persistent handles. An empty map is fine for
listing cached records with `key_iter`. Opening may remove stale session
files and invalid records. The cache holds an exclusive advisory lock on
`.lock` until drop. A competing open returns `VtpmError::CacheBusy` without
waiting.

## Pass an object to another process

1. Run `TPM2_ContextSave` and call `save_transient` with the context, object
   and parent public areas and replay commands. Keep the returned virtual
   handle separate from the TPM's transient handle.
2. Check `flush()` for write errors, then drop the cache to release the lock.
   Drop attempts a final flush but can only log errors.
3. Reopen the directory and call `find_by_handle` or `find_by_name`. For a
   parent chain, `fetch_ancestors` returns handles from root to target.
4. Load the saved context on the same TPM. Use the handle returned by
   `TPM2_ContextLoad` for TPM commands. Keep the original key file and parent
   inputs in case a TPM reset invalidates the context.

## Track persistent handles

`new` does not compare cached records with the TPM. To drop stale persistent
records, open the cache first, collect a **complete** map from persistent
handles to Names, then call `reconcile_persistent`. This map runs in the
opposite direction to the one passed to `new`. A partial snapshot can delete
records and their transient descendants. `from_snapshot` opens and reconciles
in one step if you already have a current, complete snapshot.

`remove` changes only the cache. Call `promote_transient` only after
`TPM2_EvictControl` has made the object persistent on the TPM.

## Select a backend

The default backend is `openssl`. Disable default features before selecting
`aws-lc` or `aws-lc-fips` across the TPM crates in your application.

[API documentation](https://docs.rs/tpm2-vtpm)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
