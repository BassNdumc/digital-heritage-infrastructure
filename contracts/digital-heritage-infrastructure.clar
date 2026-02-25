;; digital-heritage-infrastructure

;; ========================================
;; DATA STRUCTURE DEFINITIONS
;; ========================================

;; Asset tracking registry containing detailed records
(define-map inventory-ledger
  { item-identifier: uint }
  {
    item-label: (string-ascii 64),
    owner-address: principal,
    weight-metric: uint,
    registration-block: uint,
    location-code: (string-ascii 32),
    description-field: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for authorized viewers
(define-map access-control-list
  { item-identifier: uint, requester-address: principal }
  { 
    is-authorized: bool,
    granted-by: principal,
    grant-block: uint
  }
)

;; Watchlist entries for user monitoring preferences
(define-map monitoring-preferences
  { monitor-address: principal, monitored-item: uint }
  {
    subscription-created: uint,
    subscription-modified: uint
  }
)

;; ========================================
;; CONSTANT ERROR DEFINITIONS
;; ========================================
(define-constant ERROR_ITEM_NOT_FOUND (err u301))
(define-constant ERROR_DUPLICATE_ENTRY (err u302))
(define-constant ERROR_INVALID_STRING (err u303))
(define-constant ERROR_INVALID_NUMERIC (err u304))
(define-constant ERROR_NOT_AUTHORIZED (err u305))
(define-constant ERROR_ZONE_MALFORMED (err u306))
(define-constant ERROR_FORBIDDEN_ACTION (err u307))
(define-constant ERROR_ACCESS_RESTRICTED (err u308))
(define-constant ERROR_TOKEN_MISMATCH (err u309))
(define-constant ERROR_INVALID_ADDRESS (err u310))
(define-constant ERROR_WATCHLIST_EXISTS (err u311))
(define-constant ERROR_WATCHLIST_MISSING (err u312))

;; ========================================
;; ADMINISTRATIVE CONFIGURATION
;; ========================================
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; ========================================
;; STATE VARIABLES
;; ========================================
(define-data-var inventory-counter uint u0)

;; ========================================
;; INVENTORY REGISTRATION OPERATIONS
;; ========================================

;; Register new inventory item with full validation
(define-public (register-inventory-item (label (string-ascii 64)) (weight uint) (location (string-ascii 32)) 
                                        (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-identifier (+ (var-get inventory-counter) u1))
    )
    (asserts! (> (len label) u0) ERROR_INVALID_STRING)
    (asserts! (< (len label) u65) ERROR_INVALID_STRING)
    (asserts! (> (len description) u0) ERROR_INVALID_STRING)
    (asserts! (< (len description) u129) ERROR_INVALID_STRING)
    (asserts! (> weight u0) ERROR_INVALID_NUMERIC)
    (asserts! (< weight u1000000000) ERROR_INVALID_NUMERIC)
    (asserts! (> (len location) u0) ERROR_ZONE_MALFORMED)
    (asserts! (< (len location) u33) ERROR_ZONE_MALFORMED)
    (asserts! (verify-tags-array tags) ERROR_INVALID_STRING)

    (map-insert inventory-ledger
      { item-identifier: next-identifier }
      {
        item-label: label,
        owner-address: tx-sender,
        weight-metric: weight,
        registration-block: block-height,
        location-code: location,
        description-field: description,
        category-tags: tags
      }
    )

    (map-insert access-control-list
      { item-identifier: next-identifier, requester-address: tx-sender }
      { 
        is-authorized: true,
        granted-by: tx-sender,
        grant-block: block-height
      }
    )

    (var-set inventory-counter next-identifier)
    (ok next-identifier)
  )
)

;; ========================================
;; MODIFICATION OPERATIONS
;; ========================================

;; Modify inventory item details with authorization
(define-public (modify-inventory-details (item-identifier uint) (new-label (string-ascii 64)) (new-weight uint) 
                                         (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                         (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-ledger { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (is-eq (get owner-address inventory-record) tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (> (len new-label) u0) ERROR_INVALID_STRING)
    (asserts! (< (len new-label) u65) ERROR_INVALID_STRING)
    (asserts! (> (len new-description) u0) ERROR_INVALID_STRING)
    (asserts! (< (len new-description) u129) ERROR_INVALID_STRING)
    (asserts! (> new-weight u0) ERROR_INVALID_NUMERIC)
    (asserts! (< new-weight u1000000000) ERROR_INVALID_NUMERIC)
    (asserts! (> (len new-location) u0) ERROR_ZONE_MALFORMED)
    (asserts! (< (len new-location) u33) ERROR_ZONE_MALFORMED)
    (asserts! (verify-tags-array new-tags) ERROR_INVALID_STRING)

    (map-set inventory-ledger
      { item-identifier: item-identifier }
      (merge inventory-record { 
        item-label: new-label, 
        weight-metric: new-weight, 
        location-code: new-location, 
        description-field: new-description, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; ACCESS PERMISSION FUNCTIONS
;; ========================================

;; Grant viewing access to external principal
(define-public (grant-viewing-access (item-identifier uint) (requester-address principal))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-ledger { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (verify-ownership item-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq requester-address tx-sender)) ERROR_TOKEN_MISMATCH)

    (map-set access-control-list
      { item-identifier: item-identifier, requester-address: requester-address }
      { 
        is-authorized: true,
        granted-by: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke viewing access from external principal
(define-public (revoke-viewing-access (item-identifier uint) (requester-address principal))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-ledger { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-list { item-identifier: item-identifier, requester-address: requester-address }) ERROR_NOT_AUTHORIZED))
    )
    (asserts! (item-exists item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (verify-ownership item-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq requester-address tx-sender)) ERROR_TOKEN_MISMATCH)

    (map-delete access-control-list { item-identifier: item-identifier, requester-address: requester-address })

    (if (is-being-monitored item-identifier requester-address)
      (map-delete monitoring-preferences { monitor-address: requester-address, monitored-item: item-identifier })
      true
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER FUNCTIONS
;; ========================================

;; Transfer ownership to new principal
(define-public (transfer-item-ownership (item-identifier uint) (new-owner principal))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-ledger { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (verify-ownership item-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERROR_TOKEN_MISMATCH)
    (asserts! (validate-principal new-owner) ERROR_INVALID_ADDRESS)

    (map-set inventory-ledger
      { item-identifier: item-identifier }
      (merge inventory-record { owner-address: new-owner })
    )

    (map-set access-control-list
      { item-identifier: item-identifier, requester-address: new-owner }
      {
        is-authorized: true,
        granted-by: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; AUTHENTICATION VERIFICATION OPERATIONS
;; ========================================

;; Process two-factor authentication request
(define-public (process-twofactor-verification (item-identifier uint) (verification-token uint) (action-description (string-ascii 32)))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-ledger { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-list { item-identifier: item-identifier, requester-address: tx-sender }) ERROR_ACCESS_RESTRICTED))
      (hash-result (+ item-identifier block-height (get weight-metric inventory-record)))
    )
    (asserts! (item-exists item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (check-viewing-rights item-identifier tx-sender) ERROR_ACCESS_RESTRICTED)
    (asserts! (> (len action-description) u0) ERROR_INVALID_STRING)
    (asserts! (< (len action-description) u33) ERROR_INVALID_STRING)
    (asserts! (> verification-token u0) ERROR_TOKEN_MISMATCH)
    (asserts! (is-eq (mod hash-result u1000) (mod verification-token u1000)) ERROR_TOKEN_MISMATCH)

    (map-set access-control-list
      { item-identifier: item-identifier, requester-address: tx-sender }
      (merge access-record { grant-block: block-height })
    )

    (ok hash-result)
  )
)

;; ========================================
;; AUDIT LOGGING OPERATIONS
;; ========================================

;; Create activity log entry for tracking
(define-public (create-activity-log (item-identifier uint) (activity-type (string-ascii 32)) (activity-notes (string-ascii 96)))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-ledger { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (check-viewing-rights item-identifier tx-sender) ERROR_ACCESS_RESTRICTED)
    (asserts! (> (len activity-type) u0) ERROR_INVALID_STRING)
    (asserts! (< (len activity-type) u33) ERROR_INVALID_STRING)
    (asserts! (> (len activity-notes) u0) ERROR_INVALID_STRING)
    (asserts! (< (len activity-notes) u97) ERROR_INVALID_STRING)

    (map-set access-control-list
      { item-identifier: item-identifier, requester-address: tx-sender }
      { 
        is-authorized: true,
        granted-by: tx-sender,
        grant-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; VALIDATION AND VERIFICATION OPERATIONS
;; ========================================

;; Execute comprehensive validation checks
(define-public (execute-validation-protocol (item-identifier uint))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-ledger { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
      (owner-access (map-get? access-control-list { item-identifier: item-identifier, requester-address: (get owner-address inventory-record) }))
    )
    (asserts! (item-exists item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (verify-ownership item-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (is-some owner-access) ERROR_ACCESS_RESTRICTED)
    (asserts! (and (> (len (get item-label inventory-record)) u0) (< (len (get item-label inventory-record)) u65)) ERROR_INVALID_STRING)
    (asserts! (and (> (get weight-metric inventory-record) u0) (< (get weight-metric inventory-record) u1000000000)) ERROR_INVALID_NUMERIC)
    (asserts! (and (> (len (get location-code inventory-record)) u0) (< (len (get location-code inventory-record)) u33)) ERROR_ZONE_MALFORMED)
    (asserts! (and (> (len (get description-field inventory-record)) u0) (< (len (get description-field inventory-record)) u129)) ERROR_INVALID_STRING)
    (asserts! (verify-tags-array (get category-tags inventory-record)) ERROR_INVALID_STRING)

    (ok true)
  )
)


;; ========================================
;; INTERNAL HELPER FUNCTIONS
;; ========================================

;; Validate individual category tag format
(define-private (validate-tag-format (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Verify category tags array compliance
(define-private (verify-tags-array (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-tag-format tags)) (len tags))
  )
)

;; Check if inventory item exists
(define-private (item-exists (item-identifier uint))
  (is-some (map-get? inventory-ledger { item-identifier: item-identifier }))
)

;; Verify ownership of inventory item
(define-private (verify-ownership (item-identifier uint) (check-address principal))
  (match (map-get? inventory-ledger { item-identifier: item-identifier })
    inventory-record (is-eq (get owner-address inventory-record) check-address)
    false
  )
)

;; Validate principal is not zero address
(define-private (validate-principal (target-address principal))
  (not (is-eq target-address 'ST000000000000000000002AMW42H))
)

;; Check viewing authorization status
(define-private (check-viewing-rights (item-identifier uint) (requester-address principal))
  (match (map-get? access-control-list { item-identifier: item-identifier, requester-address: requester-address })
    access-record (get is-authorized access-record)
    false
  )
)

;; Verify item is in monitoring list
(define-private (is-being-monitored (item-identifier uint) (monitor-address principal))
  (is-some (map-get? monitoring-preferences { monitor-address: monitor-address, monitored-item: item-identifier }))
)

;; ========================================
;; READ-ONLY INTERFACE FUNCTIONS
;; ========================================

;; Retrieve authorization status for specific item and principal
(define-read-only (fetch-authorization-status (item-identifier uint) (requester-address principal))
  (ok (check-viewing-rights item-identifier requester-address))
)

;; ========================================
;; EMERGENCY ADMINISTRATIVE OPERATIONS
;; ========================================

;; Execute administrative takeover with justification
(define-public (execute-admin-takeover (item-identifier uint) (new-controller principal) (reason-statement (string-ascii 64)))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-ledger { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) ERROR_NOT_AUTHORIZED)
    (asserts! (item-exists item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (validate-principal new-controller) ERROR_INVALID_ADDRESS)
    (asserts! (> (len reason-statement) u0) ERROR_INVALID_STRING)
    (asserts! (< (len reason-statement) u65) ERROR_INVALID_STRING)
    (asserts! (not (is-eq new-controller (get owner-address inventory-record))) ERROR_TOKEN_MISMATCH)

    (map-set inventory-ledger
      { item-identifier: item-identifier }
      (merge inventory-record { owner-address: new-controller })
    )

    (map-set access-control-list
      { item-identifier: item-identifier, requester-address: new-controller }
      {
        is-authorized: true,
        granted-by: SYSTEM_ADMINISTRATOR,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

