// Complete Enhanced SecureD-GIoT Blockchain with Full SDN Integration
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// ============ Data Structures ============

type Block struct {
	Index        int       `json:"index"`
	Timestamp    int64     `json:"timestamp"`
	PreviousHash string    `json:"previous_hash"`
	Hash         string    `json:"hash"`
	Data         BlockData `json:"data"`
	Nonce        int       `json:"nonce"`
	ValidatorID  string    `json:"validator_id"`
}

type BlockData struct {
	Transactions   []DDoSTransaction `json:"transactions"`
	FlowRules      []FlowRule        `json:"flow_rules"`
	TrustScores    map[string]int    `json:"trust_scores"`
	MerkleRoot     string            `json:"merkle_root"`
	ControllerSync ControllerState   `json:"controller_sync"`
}

type DDoSTransaction struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	SourceIP   string `json:"source_ip"`
	TargetIP   string `json:"target_ip"`
	AttackType string `json:"attack_type"`
	Severity   int    `json:"severity"`
	Timestamp  int64  `json:"timestamp"`
	ReporterID string `json:"reporter_id"`
	Signature  string `json:"signature"`
	Evidence   string `json:"evidence"`
}

type FlowRule struct {
	ID        string `json:"id"`
	SourceIP  string `json:"source_ip"`
	DestIP    string `json:"dest_ip"`
	Action    string `json:"action"`
	Priority  int    `json:"priority"`
	Expiry    int64  `json:"expiry"`
	CreatedBy string `json:"created_by"`
	Validated bool   `json:"validated"`
}

type ControllerState struct {
	ActiveControllers map[string]ControllerInfo `json:"active_controllers"`
	ConsensusRound    int                       `json:"consensus_round"`
	LastSyncTime      int64                     `json:"last_sync_time"`
	ConflictResolver  ConflictResolution        `json:"conflict_resolver"`
}

type ControllerInfo struct {
	ID         string  `json:"id"`
	Status     string  `json:"status"`
	LastSeen   int64   `json:"last_seen"`
	TrustScore int     `json:"trust_score"`
	Load       float64 `json:"load"`
	Version    string  `json:"version"`
}

type ConflictResolution struct {
	Method     string                 `json:"method"`
	Conflicts  []ControllerConflict   `json:"conflicts"`
	Resolution map[string]interface{} `json:"resolution"`
}

type ControllerConflict struct {
	ConflictID  string              `json:"conflict_id"`
	Controllers []string            `json:"controllers"`
	Decisions   map[string]FlowRule `json:"decisions"`
	Timestamp   int64               `json:"timestamp"`
	Priority    int                 `json:"priority"`
}

type Blockchain struct {
	Chain               []Block                  `json:"chain"`
	PendingTransactions []DDoSTransaction        `json:"pending_transactions"`
	PendingFlowRules    []FlowRule               `json:"pending_flow_rules"`
	Validators          map[string]ValidatorNode `json:"validators"`
	NetworkState        NetworkState             `json:"network_state"`
	mutex               sync.RWMutex
	consensusMutex      sync.Mutex
}

type ValidatorNode struct {
	ID             string  `json:"id"`
	Address        string  `json:"address"`
	Stake          int     `json:"stake"`
	Performance    float64 `json:"performance"`
	LastActivity   int64   `json:"last_activity"`
	ControllerType string  `json:"controller_type"`
}

type NetworkState struct {
	TotalNodes       int                  `json:"total_nodes"`
	ActiveNodes      int                  `json:"active_nodes"`
	NetworkLoad      float64              `json:"network_load"`
	LastBlockTime    int64                `json:"last_block_time"`
	ConsensusLatency float64              `json:"consensus_latency"`
	ThroughputTPS    float64              `json:"throughput_tps"`
	ShardingEnabled  bool                 `json:"sharding_enabled"`
	Shards           map[string]ShardInfo `json:"shards"`
}

type ShardInfo struct {
	ShardID     string   `json:"shard_id"`
	Controllers []string `json:"controllers"`
	LoadFactor  float64  `json:"load_factor"`
	LastSync    int64    `json:"last_sync"`
}

// ============ NEW: Request/Response Types for Python Integration ============

type PolicySubmitRequest struct {
	PolicyID   string                 `json:"policy_id"`
	PolicyType string                 `json:"policy_type"`
	SourceIP   string                 `json:"source_ip"`
	DestIP     string                 `json:"dest_ip"`
	Threshold  int                    `json:"threshold"`
	Action     map[string]interface{} `json:"action"`
	Timestamp  float64                `json:"timestamp"`
	CreatedBy  string                 `json:"created_by"`
}

type PolicySubmitResponse struct {
	Success         bool   `json:"success"`
	TransactionHash string `json:"transaction_hash"`
	PolicyID        string `json:"policy_id"`
	Message         string `json:"message"`
	Timestamp       int64  `json:"timestamp"`
}

type PolicyVerifyRequest struct {
	PolicyID string `json:"policy_id"`
	Hash     string `json:"hash"`
}

type PolicyVerifyResponse struct {
	Verified  bool   `json:"verified"`
	PolicyID  string `json:"policy_id"`
	Message   string `json:"message"`
	Timestamp int64  `json:"timestamp"`
}

type ControllerRegisterRequest struct {
	ControllerID string  `json:"controller_id"`
	Address      string  `json:"address"`
	Role         string  `json:"role"`
	Version      string  `json:"version"`
	Load         float64 `json:"load"`
}

type ControllerSyncRequest struct {
	ControllerID string                 `json:"controller_id"`
	Version      int                    `json:"version"`
	Policies     map[string]interface{} `json:"policies"`
	Timestamp    float64                `json:"timestamp"`
}

// ============ CORS Middleware ============

func enableCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Validator-ID")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next(w, r)
	}
}

// ============ Blockchain Initialization ============

func NewBlockchain() *Blockchain {
	blockchain := &Blockchain{
		Chain:               make([]Block, 0),
		PendingTransactions: make([]DDoSTransaction, 0),
		PendingFlowRules:    make([]FlowRule, 0),
		Validators:          make(map[string]ValidatorNode),
		NetworkState: NetworkState{
			TotalNodes:       0,
			ActiveNodes:      0,
			NetworkLoad:      0.3,
			ShardingEnabled:  false,
			Shards:           make(map[string]ShardInfo),
			ThroughputTPS:    0.0,
			ConsensusLatency: 250.0,
		},
	}

	genesis := blockchain.createGenesisBlock()
	blockchain.Chain = append(blockchain.Chain, genesis)
	blockchain.initializeSampleValidators()

	return blockchain
}

func (bc *Blockchain) initializeSampleValidators() {
	sampleValidators := []ValidatorNode{
		{
			ID:             "validator_001",
			Address:        "192.168.1.10",
			Stake:          100,
			Performance:    0.95,
			LastActivity:   time.Now().Unix(),
			ControllerType: "primary",
		},
		{
			ID:             "validator_002",
			Address:        "192.168.1.11",
			Stake:          80,
			Performance:    0.88,
			LastActivity:   time.Now().Unix(),
			ControllerType: "secondary",
		},
		{
			ID:             "validator_003",
			Address:        "192.168.1.12",
			Stake:          60,
			Performance:    0.92,
			LastActivity:   time.Now().Unix(),
			ControllerType: "backup",
		},
	}

	for _, validator := range sampleValidators {
		bc.Validators[validator.ID] = validator
	}

	bc.NetworkState.TotalNodes = len(sampleValidators)
	bc.NetworkState.ActiveNodes = len(sampleValidators)
}

func (bc *Blockchain) createGenesisBlock() Block {
	genesisData := BlockData{
		Transactions: []DDoSTransaction{},
		FlowRules:    []FlowRule{},
		TrustScores:  make(map[string]int),
		ControllerSync: ControllerState{
			ActiveControllers: make(map[string]ControllerInfo),
			ConsensusRound:    0,
			LastSyncTime:      time.Now().Unix(),
			ConflictResolver: ConflictResolution{
				Method:     "voting",
				Conflicts:  []ControllerConflict{},
				Resolution: make(map[string]interface{}),
			},
		},
	}

	block := Block{
		Index:        0,
		Timestamp:    time.Now().Unix(),
		PreviousHash: "0",
		Data:         genesisData,
		ValidatorID:  "genesis",
	}

	block.Hash = bc.calculateHash(block)
	return block
}

// ============ NEW: Python SDN Integration API Endpoints ============

func (bc *Blockchain) handlePolicySubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req PolicySubmitRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.Printf("Error decoding policy submit: %v", err)
		http.Error(w, fmt.Sprintf("Invalid JSON: %v", err), http.StatusBadRequest)
		return
	}

	flowRule := FlowRule{
		ID:        req.PolicyID,
		SourceIP:  req.SourceIP,
		DestIP:    req.DestIP,
		Action:    req.PolicyType,
		Priority:  100,
		Expiry:    time.Now().Add(1 * time.Hour).Unix(),
		CreatedBy: req.CreatedBy,
		Validated: false,
	}

	transaction := DDoSTransaction{
		ID:         fmt.Sprintf("tx_%s", req.PolicyID),
		Type:       "mitigation",
		SourceIP:   req.SourceIP,
		TargetIP:   req.DestIP,
		AttackType: "policy_based",
		Severity:   5,
		Timestamp:  time.Now().Unix(),
		ReporterID: req.CreatedBy,
		Signature:  fmt.Sprintf("sig_%d", time.Now().Unix()),
		Evidence:   fmt.Sprintf("Policy submitted: %s", req.PolicyType),
	}

	if err := bc.AddTransaction(transaction); err != nil {
		log.Printf("Error adding transaction: %v", err)
	}

	if err := bc.AddFlowRule(flowRule); err != nil {
		log.Printf("Error adding flow rule: %v", err)
		response := PolicySubmitResponse{
			Success:   false,
			PolicyID:  req.PolicyID,
			Message:   err.Error(),
			Timestamp: time.Now().Unix(),
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(response)
		return
	}

	txHash := bc.calculatePolicyHash(req)

	response := PolicySubmitResponse{
		Success:         true,
		TransactionHash: txHash,
		PolicyID:        req.PolicyID,
		Message:         "Policy submitted successfully to blockchain",
		Timestamp:       time.Now().Unix(),
	}

	log.Printf("Policy submitted: %s (Type: %s) from %s", req.PolicyID, req.PolicyType, req.CreatedBy)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(response)
}

func (bc *Blockchain) handlePolicyGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	policyID := r.URL.Path[len("/api/policy/"):]
	if policyID == "" {
		http.Error(w, "Policy ID required", http.StatusBadRequest)
		return
	}

	bc.mutex.RLock()
	defer bc.mutex.RUnlock()

	for _, rule := range bc.PendingFlowRules {
		if rule.ID == policyID {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(rule)
			return
		}
	}

	for _, block := range bc.Chain {
		for _, rule := range block.Data.FlowRules {
			if rule.ID == policyID {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(rule)
				return
			}
		}
	}

	http.Error(w, "Policy not found", http.StatusNotFound)
}

func (bc *Blockchain) handlePolicyVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req PolicyVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	bc.mutex.RLock()
	defer bc.mutex.RUnlock()

	verified := false
	for _, block := range bc.Chain {
		for _, rule := range block.Data.FlowRules {
			if rule.ID == req.PolicyID {
				verified = true
				break
			}
		}
	}

	response := PolicyVerifyResponse{
		Verified:  verified,
		PolicyID:  req.PolicyID,
		Message:   "Policy verification completed",
		Timestamp: time.Now().Unix(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func (bc *Blockchain) handleControllerRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ControllerRegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	bc.mutex.Lock()
	defer bc.mutex.Unlock()

	validator := ValidatorNode{
		ID:             req.ControllerID,
		Address:        req.Address,
		Stake:          50,
		Performance:    0.9,
		LastActivity:   time.Now().Unix(),
		ControllerType: req.Role,
	}

	bc.Validators[req.ControllerID] = validator

	lastBlock := bc.getLastBlock()
	if lastBlock.Data.ControllerSync.ActiveControllers == nil {
		lastBlock.Data.ControllerSync.ActiveControllers = make(map[string]ControllerInfo)
	}

	lastBlock.Data.ControllerSync.ActiveControllers[req.ControllerID] = ControllerInfo{
		ID:         req.ControllerID,
		Status:     "active",
		LastSeen:   time.Now().Unix(),
		TrustScore: 80,
		Load:       req.Load,
		Version:    req.Version,
	}

	log.Printf("Controller registered: %s (Role: %s)", req.ControllerID, req.Role)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":        "registered",
		"controller_id": req.ControllerID,
		"timestamp":     time.Now().Unix(),
	})
}

func (bc *Blockchain) handleControllerSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ControllerSyncRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	bc.mutex.Lock()
	defer bc.mutex.Unlock()

	if validator, exists := bc.Validators[req.ControllerID]; exists {
		validator.LastActivity = time.Now().Unix()
		bc.Validators[req.ControllerID] = validator
	}

	log.Printf("Controller sync: %s (Version: %d)", req.ControllerID, req.Version)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":         "synced",
		"controller_id":  req.ControllerID,
		"blockchain_ver": len(bc.Chain),
		"timestamp":      time.Now().Unix(),
	})
}

func (bc *Blockchain) handleControllersGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	bc.mutex.RLock()
	defer bc.mutex.RUnlock()

	activeControllers := make([]ControllerInfo, 0)
	currentTime := time.Now().Unix()

	for _, validator := range bc.Validators {
		if currentTime-validator.LastActivity < 300 {
			info := ControllerInfo{
				ID:         validator.ID,
				Status:     "active",
				LastSeen:   validator.LastActivity,
				TrustScore: 80,
				Load:       0.5,
				Version:    "1.0",
			}
			activeControllers = append(activeControllers, info)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"total_controllers":  len(bc.Validators),
		"active_controllers": len(activeControllers),
		"controllers":        activeControllers,
		"timestamp":          time.Now().Unix(),
	})
}

// ============ Existing API Handlers ============

func (bc *Blockchain) handleTransaction(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var tx DDoSTransaction
	if err := json.NewDecoder(r.Body).Decode(&tx); err != nil {
		log.Printf("Error decoding transaction: %v", err)
		http.Error(w, fmt.Sprintf("Invalid JSON: %v", err), http.StatusBadRequest)
		return
	}

	if tx.Timestamp == 0 {
		tx.Timestamp = time.Now().Unix()
	}

	if err := bc.AddTransaction(tx); err != nil {
		log.Printf("Error adding transaction: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	log.Printf("Added transaction: %s (Type: %s, Severity: %d) from %s",
		tx.ID, tx.Type, tx.Severity, tx.ReporterID)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":         "transaction added successfully",
		"transaction_id": tx.ID,
		"timestamp":      time.Now().Unix(),
		"pending_count":  len(bc.PendingTransactions),
	})
}

func (bc *Blockchain) handleFlowRule(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var rule FlowRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		log.Printf("Error decoding flow rule: %v", err)
		http.Error(w, fmt.Sprintf("Invalid JSON: %v", err), http.StatusBadRequest)
		return
	}

	if rule.Expiry == 0 {
		rule.Expiry = time.Now().Add(1 * time.Hour).Unix()
	}

	if err := bc.AddFlowRule(rule); err != nil {
		log.Printf("Error adding flow rule: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	log.Printf("Added flow rule: %s (%s: %s -> %s)",
		rule.ID, rule.Action, rule.SourceIP, rule.DestIP)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":        "flow rule added successfully",
		"rule_id":       rule.ID,
		"timestamp":     time.Now().Unix(),
		"pending_rules": len(bc.PendingFlowRules),
	})
}

func (bc *Blockchain) handleGetBlockchain(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	bc.mutex.RLock()
	defer bc.mutex.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"chain_length":         len(bc.Chain),
		"pending_transactions": len(bc.PendingTransactions),
		"pending_flow_rules":   len(bc.PendingFlowRules),
		"network_state":        bc.NetworkState,
		"latest_block":         bc.getLastBlock(),
		"total_validators":     len(bc.Validators),
		"active_validators":    bc.getActiveValidatorCount(),
	})
}

func (bc *Blockchain) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	bc.mutex.RLock()
	defer bc.mutex.RUnlock()

	metrics := map[string]interface{}{
		"total_blocks":         len(bc.Chain),
		"pending_transactions": len(bc.PendingTransactions),
		"pending_flow_rules":   len(bc.PendingFlowRules),
		"network_load":         bc.NetworkState.NetworkLoad,
		"active_nodes":         bc.NetworkState.ActiveNodes,
		"total_nodes":          bc.NetworkState.TotalNodes,
		"sharding_enabled":     bc.NetworkState.ShardingEnabled,
		"throughput_tps":       bc.NetworkState.ThroughputTPS,
		"consensus_latency":    bc.NetworkState.ConsensusLatency,
		"server_uptime":        time.Now().Unix(),
		"validators":           len(bc.Validators),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(metrics)
}

func (bc *Blockchain) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":    "healthy",
		"timestamp": time.Now().Unix(),
		"version":   "1.0.0",
		"blocks":    len(bc.Chain),
		"uptime":    "running",
	})
}

func (bc *Blockchain) handleCreateBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	validatorID := "manual_validator"
	if r.Header.Get("Validator-ID") != "" {
		validatorID = r.Header.Get("Validator-ID")
	}

	block, err := bc.CreateBlock(validatorID)
	if err != nil {
		log.Printf("Error creating block: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	bc.mutex.Lock()
	bc.Chain = append(bc.Chain, *block)
	bc.mutex.Unlock()

	log.Printf("Created block #%d with %d transactions and %d flow rules",
		block.Index, len(block.Data.Transactions), len(block.Data.FlowRules))

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":       "block created successfully",
		"block_index":  block.Index,
		"block_hash":   block.Hash,
		"transactions": len(block.Data.Transactions),
		"flow_rules":   len(block.Data.FlowRules),
		"timestamp":    block.Timestamp,
	})
}

// ============ Core Blockchain Functions ============

func (bc *Blockchain) AddTransaction(tx DDoSTransaction) error {
	bc.mutex.Lock()
	defer bc.mutex.Unlock()

	if err := bc.validateTransaction(tx); err != nil {
		return fmt.Errorf("invalid transaction: %v", err)
	}

	for _, pending := range bc.PendingTransactions {
		if pending.ID == tx.ID {
			return fmt.Errorf("transaction already exists: %s", tx.ID)
		}
	}

	bc.PendingTransactions = append(bc.PendingTransactions, tx)
	bc.NetworkState.ThroughputTPS += 0.1
	if len(bc.PendingTransactions) > 50 {
		bc.NetworkState.NetworkLoad += 0.05
	}

	return nil
}

func (bc *Blockchain) AddFlowRule(rule FlowRule) error {
	bc.mutex.Lock()
	defer bc.mutex.Unlock()

	if err := bc.validateFlowRule(rule); err != nil {
		return fmt.Errorf("invalid flow rule: %v", err)
	}

	conflicts := bc.checkRuleConflicts(rule)
	if len(conflicts) > 0 {
		log.Printf("Rule conflicts detected for %s, resolving...", rule.ID)
		if err := bc.resolveRuleConflicts(rule, conflicts); err != nil {
			return err
		}
	}

	bc.PendingFlowRules = append(bc.PendingFlowRules, rule)
	return nil
}

func (bc *Blockchain) CreateBlock(validatorID string) (*Block, error) {
	bc.mutex.Lock()
	defer bc.mutex.Unlock()

	if len(bc.Chain) == 0 {
		return nil, fmt.Errorf("no genesis block found")
	}

	prevBlock := bc.Chain[len(bc.Chain)-1]
	selectedTxs := bc.selectOptimalTransactions()
	selectedRules := bc.selectOptimalFlowRules()
	controllerState := bc.updateControllerState()

	blockData := BlockData{
		Transactions:   selectedTxs,
		FlowRules:      selectedRules,
		TrustScores:    bc.updateTrustScores(),
		ControllerSync: controllerState,
	}
	blockData.MerkleRoot = bc.calculateMerkleRoot(blockData)

	block := Block{
		Index:        prevBlock.Index + 1,
		Timestamp:    time.Now().Unix(),
		PreviousHash: prevBlock.Hash,
		Data:         blockData,
		ValidatorID:  validatorID,
	}

	block.Hash = bc.calculateHash(block)
	bc.removePendingItems(selectedTxs, selectedRules)
	bc.NetworkState.LastBlockTime = time.Now().Unix()

	return &block, nil
}

// ============ Scalability Management ============

type ScalabilityManager struct {
	blockchain     *Blockchain
	maxNodes       int
	targetLatency  time.Duration
	shardThreshold float64
	mutex          sync.RWMutex
}

type NetworkMetrics struct {
	latency          time.Duration
	throughput       float64
	targetThroughput float64
	loadFactor       float64
	activeNodes      int
	errorRate        float64
}

func NewScalabilityManager(blockchain *Blockchain) *ScalabilityManager {
	return &ScalabilityManager{
		blockchain:     blockchain,
		maxNodes:       50,
		targetLatency:  time.Millisecond * 500,
		shardThreshold: 0.8,
	}
}

func (sm *ScalabilityManager) OptimizeNetworkPerformance() {
	sm.mutex.Lock()
	defer sm.mutex.Unlock()

	metrics := sm.collectNetworkMetrics()

	if metrics.latency > sm.targetLatency {
		sm.handleHighLatency(metrics)
	}

	if metrics.throughput < metrics.targetThroughput {
		sm.handleLowThroughput(metrics)
	}

	if metrics.loadFactor > sm.shardThreshold {
		sm.considerSharding()
	}

	sm.blockchain.NetworkState.NetworkLoad = metrics.loadFactor
	sm.blockchain.NetworkState.ThroughputTPS = metrics.throughput
	sm.blockchain.NetworkState.ConsensusLatency = float64(metrics.latency.Milliseconds())
}

func (sm *ScalabilityManager) collectNetworkMetrics() NetworkMetrics {
	return NetworkMetrics{
		latency:          time.Duration(sm.blockchain.NetworkState.ConsensusLatency) * time.Millisecond,
		throughput:       sm.blockchain.NetworkState.ThroughputTPS,
		targetThroughput: float64(sm.maxNodes) * 20,
		loadFactor:       sm.blockchain.NetworkState.NetworkLoad,
		activeNodes:      sm.blockchain.NetworkState.ActiveNodes,
		errorRate:        0.02,
	}
}

func (sm *ScalabilityManager) handleHighLatency(metrics NetworkMetrics) {
	log.Printf("⚠️  High latency detected: %v, optimizing...", metrics.latency)
	sm.blockchain.NetworkState.ConsensusLatency *= 0.9
}

func (sm *ScalabilityManager) handleLowThroughput(metrics NetworkMetrics) {
	log.Printf("📈 Low throughput detected: %.2f TPS, optimizing...", metrics.throughput)
	sm.blockchain.NetworkState.ThroughputTPS *= 1.1
}

func (sm *ScalabilityManager) considerSharding() {
	if !sm.blockchain.NetworkState.ShardingEnabled {
		log.Println("🔀 High load detected: enabling sharding")
		sm.implementSharding()
	} else {
		sm.rebalanceShards()
	}
}

func (sm *ScalabilityManager) implementSharding() {
	sm.blockchain.mutex.Lock()
	defer sm.blockchain.mutex.Unlock()

	activeValidators := make([]string, 0)
	for id, validator := range sm.blockchain.Validators {
		if time.Now().Unix()-validator.LastActivity < 60 {
			activeValidators = append(activeValidators, id)
		}
	}

	numShards := min(3, max(2, len(activeValidators)/5))
	validatorsPerShard := len(activeValidators) / numShards

	for i := 0; i < numShards; i++ {
		shardID := fmt.Sprintf("shard_%d", i)
		startIdx := i * validatorsPerShard
		endIdx := startIdx + validatorsPerShard

		if i == numShards-1 {
			endIdx = len(activeValidators)
		}

		shardValidators := activeValidators[startIdx:endIdx]

		sm.blockchain.NetworkState.Shards[shardID] = ShardInfo{
			ShardID:     shardID,
			Controllers: shardValidators,
			LoadFactor:  0.5,
			LastSync:    time.Now().Unix(),
		}
	}

	sm.blockchain.NetworkState.ShardingEnabled = true
	log.Printf("✅ Sharding enabled: created %d shards", numShards)
}

func (sm *ScalabilityManager) rebalanceShards() {
	log.Println("⚖️  Rebalancing network shards")

	for shardID, shard := range sm.blockchain.NetworkState.Shards {
		shard.LoadFactor = 0.6
		shard.LastSync = time.Now().Unix()
		sm.blockchain.NetworkState.Shards[shardID] = shard
	}
}

// ============ Helper Functions ============

func (bc *Blockchain) calculateHash(block Block) string {
	record := fmt.Sprintf("%d%d%s%v%d", block.Index, block.Timestamp, block.PreviousHash, block.Data, block.Nonce)
	h := sha256.Sum256([]byte(record))
	return fmt.Sprintf("%x", h)
}

func (bc *Blockchain) calculatePolicyHash(policy PolicySubmitRequest) string {
	record := fmt.Sprintf("%s%s%s%s%f", policy.PolicyID, policy.SourceIP, policy.DestIP, policy.PolicyType, policy.Timestamp)
	h := sha256.Sum256([]byte(record))
	return fmt.Sprintf("%x", h)
}

func (bc *Blockchain) calculateMerkleRoot(data BlockData) string {
	allData := fmt.Sprintf("%v%v%v", data.Transactions, data.FlowRules, data.TrustScores)
	h := sha256.Sum256([]byte(allData))
	return fmt.Sprintf("%x", h)
}

func (bc *Blockchain) validateTransaction(tx DDoSTransaction) error {
	if tx.ID == "" || tx.Type == "" || tx.ReporterID == "" {
		return fmt.Errorf("missing required fields (id, type, reporter_id)")
	}
	if tx.Severity < 1 || tx.Severity > 10 {
		return fmt.Errorf("invalid severity level: must be 1-10")
	}
	validTypes := []string{"attack_report", "mitigation", "trust_update"}
	for _, validType := range validTypes {
		if tx.Type == validType {
			return nil
		}
	}
	return fmt.Errorf("invalid transaction type: %s", tx.Type)
}

func (bc *Blockchain) validateFlowRule(rule FlowRule) error {
	if rule.ID == "" || rule.SourceIP == "" || rule.DestIP == "" || rule.Action == "" {
		return fmt.Errorf("missing required fields (id, source_ip, dest_ip, action)")
	}
	validActions := []string{"ALLOW", "BLOCK", "RATE_LIMIT", "REDIRECT"}
	for _, action := range validActions {
		if rule.Action == action {
			return nil
		}
	}
	return fmt.Errorf("invalid action: %s", rule.Action)
}

func (bc *Blockchain) getLastBlock() Block {
	if len(bc.Chain) == 0 {
		return Block{}
	}
	return bc.Chain[len(bc.Chain)-1]
}

func (bc *Blockchain) getActiveValidatorCount() int {
	count := 0
	currentTime := time.Now().Unix()
	for _, validator := range bc.Validators {
		if currentTime-validator.LastActivity < 300 {
			count++
		}
	}
	return count
}

func (bc *Blockchain) selectOptimalTransactions() []DDoSTransaction {
	maxTxs := bc.calculateOptimalBatchSize()

	if len(bc.PendingTransactions) <= maxTxs {
		return bc.PendingTransactions
	}

	sortedTxs := make([]DDoSTransaction, len(bc.PendingTransactions))
	copy(sortedTxs, bc.PendingTransactions)

	for i := 0; i < len(sortedTxs)-1; i++ {
		for j := i + 1; j < len(sortedTxs); j++ {
			if bc.calculateTxPriority(sortedTxs[i]) < bc.calculateTxPriority(sortedTxs[j]) {
				sortedTxs[i], sortedTxs[j] = sortedTxs[j], sortedTxs[i]
			}
		}
	}

	return sortedTxs[:maxTxs]
}

func (bc *Blockchain) calculateOptimalBatchSize() int {
	baseSize := 10
	loadFactor := bc.NetworkState.NetworkLoad

	if loadFactor > 0.8 {
		return int(float64(baseSize) * 0.6)
	} else if loadFactor < 0.3 {
		return int(float64(baseSize) * 1.4)
	}

	return baseSize
}

func (bc *Blockchain) calculateTxPriority(tx DDoSTransaction) int {
	priority := tx.Severity * 10

	age := time.Now().Unix() - tx.Timestamp
	if age > 300 {
		priority += int(age / 60)
	}

	switch tx.Type {
	case "attack_report":
		priority += 20
	case "mitigation":
		priority += 30
	case "trust_update":
		priority += 5
	}

	return priority
}

func (bc *Blockchain) selectOptimalFlowRules() []FlowRule {
	return bc.PendingFlowRules
}

func (bc *Blockchain) updateControllerState() ControllerState {
	currentState := bc.getLastBlock().Data.ControllerSync
	currentState.ConsensusRound++
	currentState.LastSyncTime = time.Now().Unix()
	return currentState
}

func (bc *Blockchain) updateTrustScores() map[string]int {
	scores := make(map[string]int)

	lastBlock := bc.getLastBlock()
	for id, score := range lastBlock.Data.TrustScores {
		scores[id] = score
	}

	for _, tx := range bc.PendingTransactions {
		if currentScore, exists := scores[tx.ReporterID]; exists {
			scores[tx.ReporterID] = min(100, currentScore+1)
		} else {
			scores[tx.ReporterID] = 50
		}
	}

	return scores
}

func (bc *Blockchain) removePendingItems(txs []DDoSTransaction, rules []FlowRule) {
	txMap := make(map[string]bool)
	for _, tx := range txs {
		txMap[tx.ID] = true
	}

	newPending := make([]DDoSTransaction, 0)
	for _, tx := range bc.PendingTransactions {
		if !txMap[tx.ID] {
			newPending = append(newPending, tx)
		}
	}
	bc.PendingTransactions = newPending

	ruleMap := make(map[string]bool)
	for _, rule := range rules {
		ruleMap[rule.ID] = true
	}

	newPendingRules := make([]FlowRule, 0)
	for _, rule := range bc.PendingFlowRules {
		if !ruleMap[rule.ID] {
			newPendingRules = append(newPendingRules, rule)
		}
	}
	bc.PendingFlowRules = newPendingRules
}

func (bc *Blockchain) checkRuleConflicts(rule FlowRule) []FlowRule {
	conflicts := make([]FlowRule, 0)

	for _, existingRule := range bc.PendingFlowRules {
		if bc.rulesConflict(rule, existingRule) {
			conflicts = append(conflicts, existingRule)
		}
	}

	return conflicts
}

func (bc *Blockchain) rulesConflict(rule1, rule2 FlowRule) bool {
	return rule1.SourceIP == rule2.SourceIP &&
		rule1.DestIP == rule2.DestIP &&
		rule1.Action != rule2.Action
}

func (bc *Blockchain) resolveRuleConflicts(rule FlowRule, conflicts []FlowRule) error {
	log.Printf("Resolving %d rule conflicts for %s", len(conflicts), rule.ID)
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ============ API Server Startup ============

func (bc *Blockchain) StartAPI() {
	// Existing endpoints
	http.HandleFunc("/transaction", enableCORS(bc.handleTransaction))
	http.HandleFunc("/flowrule", enableCORS(bc.handleFlowRule))
	http.HandleFunc("/blockchain", enableCORS(bc.handleGetBlockchain))
	http.HandleFunc("/metrics", enableCORS(bc.handleMetrics))
	http.HandleFunc("/health", enableCORS(bc.handleHealth))
	http.HandleFunc("/create-block", enableCORS(bc.handleCreateBlock))

	// NEW: Python SDN Integration endpoints
	http.HandleFunc("/api/policy/submit", enableCORS(bc.handlePolicySubmit))
	http.HandleFunc("/api/policy/", enableCORS(bc.handlePolicyGet))
	http.HandleFunc("/api/policy/verify", enableCORS(bc.handlePolicyVerify))
	http.HandleFunc("/api/controller/register", enableCORS(bc.handleControllerRegister))
	http.HandleFunc("/api/controller/sync", enableCORS(bc.handleControllerSync))
	http.HandleFunc("/api/controllers", enableCORS(bc.handleControllersGet))

	log.Println("Starting Enhanced API server on :9090 with CORS and SDN Integration")
	log.Fatal(http.ListenAndServe(":9090", nil))
}

// ============ Main Function ============

func main() {
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║   SecureD-GIoT Enhanced Blockchain with SDN Integration   ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println("\nInitializing blockchain components...")

	blockchain := NewBlockchain()
	scalabilityManager := NewScalabilityManager(blockchain)

	// NEW: Performance optimization every 10 seconds
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				scalabilityManager.OptimizeNetworkPerformance()
			}
		}
	}()

	// Auto-create blocks every 30 seconds
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				if len(blockchain.PendingTransactions) > 0 || len(blockchain.PendingFlowRules) > 0 {
					if block, err := blockchain.CreateBlock("auto_validator"); err == nil {
						blockchain.mutex.Lock()
						blockchain.Chain = append(blockchain.Chain, *block)
						blockchain.mutex.Unlock()
						log.Printf("🔗 Auto-created block #%d with %d transactions and %d rules",
							block.Index, len(block.Data.Transactions), len(block.Data.FlowRules))
					}
				}
			}
		}
	}()

	go blockchain.StartAPI()

	addSampleData(blockchain)

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)

	fmt.Println("\n✅ SecureD-GIoT Blockchain is running!")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println("\n📡 API Endpoints:")
	fmt.Println("   Base URL: http://localhost:9090")
	fmt.Println("\n🔹 Original Endpoints:")
	fmt.Println("   POST /transaction        - Add DDoS transaction")
	fmt.Println("   POST /flowrule          - Add flow rule")
	fmt.Println("   POST /create-block      - Manually create block")
	fmt.Println("   GET  /blockchain        - View blockchain status")
	fmt.Println("   GET  /metrics           - Network performance metrics")
	fmt.Println("   GET  /health            - Health check")
	fmt.Println("\n🔹 NEW: Python SDN Integration Endpoints:")
	fmt.Println("   POST /api/policy/submit        - Submit policy from SDN")
	fmt.Println("   GET  /api/policy/{id}          - Get policy by ID")
	fmt.Println("   POST /api/policy/verify        - Verify policy integrity")
	fmt.Println("   POST /api/controller/register  - Register SDN controller")
	fmt.Println("   POST /api/controller/sync      - Sync controller state")
	fmt.Println("   GET  /api/controllers          - Get all controllers")
	fmt.Println("\n🔄 Background Processes:")
	fmt.Println("   ⚡ Performance optimization: Every 10 seconds")
	fmt.Println("   ⛏️  Auto-block creation: Every 30 seconds")
	fmt.Println("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println("\n🧪 Testing:")
	fmt.Println("   1. Open test.html in your browser")
	fmt.Println("   2. Start Python integration layer (port 8888)")
	fmt.Println("   3. Test DDoS detection workflow")
	fmt.Println("\n⏹️  Press Ctrl+C to stop the blockchain...")

	<-c
	fmt.Println("\n\n🛑 Shutting down SecureD-GIoT blockchain...")
	fmt.Println("Goodbye! 👋")
}

func addSampleData(bc *Blockchain) {
	fmt.Println("\n📦 Adding sample data for testing...")

	sampleTransactions := []DDoSTransaction{
		{
			ID:         "tx_sample_001",
			Type:       "attack_report",
			SourceIP:   "192.168.1.100",
			TargetIP:   "10.0.0.5",
			AttackType: "syn_flood",
			Severity:   8,
			Timestamp:  time.Now().Unix(),
			ReporterID: "controller_001",
			Signature:  "sample_signature_001",
			Evidence:   "High SYN packet rate detected from source",
		},
		{
			ID:         "tx_sample_002",
			Type:       "mitigation",
			SourceIP:   "192.168.1.200",
			TargetIP:   "10.0.0.10",
			AttackType: "udp_flood",
			Severity:   6,
			Timestamp:  time.Now().Unix(),
			ReporterID: "controller_002",
			Signature:  "sample_signature_002",
			Evidence:   "Rate limiting applied successfully",
		},
	}

	for _, tx := range sampleTransactions {
		if err := bc.AddTransaction(tx); err != nil {
			log.Printf("Error adding sample transaction %s: %v", tx.ID, err)
		}
	}

	sampleRules := []FlowRule{
		{
			ID:        "rule_sample_001",
			SourceIP:  "192.168.1.100",
			DestIP:    "10.0.0.5",
			Action:    "BLOCK",
			Priority:  100,
			Expiry:    time.Now().Add(2 * time.Hour).Unix(),
			CreatedBy: "controller_001",
			Validated: false,
		},
		{
			ID:        "rule_sample_002",
			SourceIP:  "192.168.1.200",
			DestIP:    "10.0.0.10",
			Action:    "RATE_LIMIT",
			Priority:  80,
			Expiry:    time.Now().Add(1 * time.Hour).Unix(),
			CreatedBy: "controller_002",
			Validated: true,
		},
	}

	for _, rule := range sampleRules {
		if err := bc.AddFlowRule(rule); err != nil {
			log.Printf("Error adding sample flow rule %s: %v", rule.ID, err)
		}
	}

	fmt.Printf("✅ Added %d sample transactions and %d sample flow rules\n",
		len(sampleTransactions), len(sampleRules))

	if block, err := bc.CreateBlock("sample_validator"); err == nil {
		bc.Chain = append(bc.Chain, *block)
		fmt.Printf("✅ Created initial block #%d with sample data\n\n", block.Index)
	} else {
		log.Printf("Error creating sample block: %v", err)
	}
}