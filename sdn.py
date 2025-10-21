"""
Complete SecureD-GIoT Multi-Controller SDN System
Fully integrated with Go Blockchain and Web Interface
"""

import asyncio
import aiohttp
import json
import uuid
import logging
from typing import Dict, List, Set, Optional
from dataclasses import dataclass, asdict
from enum import Enum
from datetime import datetime
from aiohttp import web

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("SDN-Controller")

# ============ Enums and Data Classes ============

class PolicyType(Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    RATE_LIMIT = "RATE_LIMIT"
    REDIRECT = "REDIRECT"

class ControllerRole(Enum):
    PRIMARY = "primary"
    BACKUP = "backup"
    SECONDARY = "secondary"

class AttackType(Enum):
    SYN_FLOOD = "syn_flood"
    UDP_FLOOD = "udp_flood"
    HTTP_FLOOD = "http_flood"
    DNS_FLOOD = "dns_flood"
    ICMP_FLOOD = "icmp_flood"
    TRAFFIC_SPIKE = "traffic_spike"

@dataclass
class FlowEntry:
    """Represents a flow rule in SDN switches"""
    flow_id: str
    match_fields: Dict
    actions: List[Dict]
    priority: int
    switch_id: str
    timestamp: float
    
    def to_dict(self):
        return asdict(self)

@dataclass
class SecurityPolicy:
    """DDoS mitigation policy"""
    policy_id: str
    policy_type: PolicyType
    source_ip: str
    dest_ip: str
    threshold: int
    action: Dict
    timestamp: float
    created_by: str
    blockchain_hash: str = None
    
    def to_dict(self):
        result = asdict(self)
        result['policy_type'] = self.policy_type.value
        return result

@dataclass
class DDoSAlert:
    """DDoS attack alert"""
    alert_id: str
    timestamp: float
    switch_id: str
    source_ip: str
    dest_ip: str
    packet_count: int
    severity: int
    attack_type: str
    detected_by: str
    mitigated: bool = False
    mitigation_rule_id: Optional[str] = None
    transaction_id: Optional[str] = None

# ============ Blockchain Integration Client ============

class BlockchainClient:
    """Interface to communicate with Go blockchain"""
    
    def __init__(self, blockchain_host: str = "localhost", blockchain_port: int = 9090):
        self.base_url = f"http://{blockchain_host}:{blockchain_port}"
        self.session = None
    
    async def initialize(self):
        """Initialize aiohttp session"""
        if not self.session:
            self.session = aiohttp.ClientSession()
    
    async def close(self):
        """Close aiohttp session"""
        if self.session:
            await self.session.close()
    
    async def submit_transaction(self, transaction_data: Dict) -> Dict:
        """Submit DDoS transaction to blockchain"""
        try:
            async with self.session.post(
                f"{self.base_url}/transaction",
                json=transaction_data,
                timeout=aiohttp.ClientTimeout(total=10)
            ) as resp:
                if resp.status in [200, 201]:
                    result = await resp.json()
                    return {"success": True, "data": result}
                else:
                    error_text = await resp.text()
                    return {"success": False, "error": error_text}
        except Exception as e:
            logger.error(f"Blockchain transaction error: {e}")
            return {"success": False, "error": str(e)}
    
    async def submit_flow_rule(self, rule_data: Dict) -> Dict:
        """Submit flow rule to blockchain"""
        try:
            async with self.session.post(
                f"{self.base_url}/flowrule",
                json=rule_data,
                timeout=aiohttp.ClientTimeout(total=10)
            ) as resp:
                if resp.status in [200, 201]:
                    result = await resp.json()
                    return {"success": True, "data": result}
                else:
                    error_text = await resp.text()
                    return {"success": False, "error": error_text}
        except Exception as e:
            logger.error(f"Blockchain flow rule error: {e}")
            return {"success": False, "error": str(e)}
    
    async def submit_policy(self, policy: SecurityPolicy) -> str:
        """Submit policy via new API endpoint"""
        try:
            payload = {
                "policy_id": policy.policy_id,
                "policy_type": policy.policy_type.value,
                "source_ip": policy.source_ip,
                "dest_ip": policy.dest_ip,
                "threshold": policy.threshold,
                "action": policy.action,
                "timestamp": policy.timestamp,
                "created_by": policy.created_by
            }
            async with self.session.post(
                f"{self.base_url}/api/policy/submit",
                json=payload,
                timeout=aiohttp.ClientTimeout(total=10)
            ) as resp:
                if resp.status in [200, 201]:
                    result = await resp.json()
                    return result.get("transaction_hash", "")
                return ""
        except Exception as e:
            logger.error(f"Policy submit error: {e}")
            return ""
    
    async def register_controller(self, controller_id: str, role: str) -> bool:
        """Register controller with blockchain"""
        try:
            payload = {
                "controller_id": controller_id,
                "address": "localhost",
                "role": role,
                "version": "1.0",
                "load": 0.5
            }
            async with self.session.post(
                f"{self.base_url}/api/controller/register",
                json=payload,
                timeout=aiohttp.ClientTimeout(total=5)
            ) as resp:
                return resp.status in [200, 201]
        except Exception as e:
            logger.error(f"Controller registration error: {e}")
            return False
    
    async def get_blockchain_status(self) -> Dict:
        """Get blockchain status"""
        try:
            async with self.session.get(
                f"{self.base_url}/blockchain",
                timeout=aiohttp.ClientTimeout(total=5)
            ) as resp:
                if resp.status == 200:
                    return await resp.json()
                return {}
        except Exception as e:
            logger.error(f"Get blockchain status error: {e}")
            return {}
    
    async def check_health(self) -> bool:
        """Check blockchain health"""
        try:
            async with self.session.get(
                f"{self.base_url}/health",
                timeout=aiohttp.ClientTimeout(total=3)
            ) as resp:
                return resp.status == 200
        except Exception:
            return False

# ============ Multi-Controller SDN ============

class SDNController:
    """SDN Controller with distributed consensus and blockchain integration"""
    
    def __init__(
        self,
        controller_id: str,
        role: ControllerRole,
        port: int,
        blockchain_client: BlockchainClient
    ):
        self.controller_id = controller_id
        self.role = role
        self.port = port
        self.is_active = True
        
        # State management
        self.switches_managed: Set[str] = set()
        self.policies: Dict[str, SecurityPolicy] = {}
        self.flows: Dict[str, FlowEntry] = {}
        self.ddos_alerts: List[DDoSAlert] = []
        self.version = 0
        
        # Peer controllers
        self.peers: Dict[str, str] = {}
        
        # Blockchain integration
        self.blockchain_client = blockchain_client
        
        logger.info(f"Initialized controller: {controller_id} ({role.value})")
    
    def add_switch(self, switch_id: str):
        """Register a switch under this controller"""
        self.switches_managed.add(switch_id)
        logger.info(f"[{self.controller_id}] Registered switch: {switch_id}")
    
    def register_peer(self, peer_id: str, peer_url: str):
        """Register another controller as peer"""
        self.peers[peer_id] = peer_url
        logger.info(f"[{self.controller_id}] Registered peer: {peer_id}")
    
    async def detect_ddos_attack(
        self,
        switch_id: str,
        source_ip: str,
        dest_ip: str,
        packet_count: int,
        threshold: int = 1000,
        attack_type: str = "traffic_spike"
    ) -> Dict:
        """
        Detect and mitigate DDoS attack
        
        Returns detailed result with transaction and rule IDs
        """
        
        # Calculate severity
        severity = self._calculate_severity(packet_count, threshold)
        is_attack = packet_count > threshold
        
        result = {
            "detected": is_attack,
            "timestamp": datetime.now().isoformat(),
            "controller_id": self.controller_id,
            "switch_id": switch_id,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "packet_count": packet_count,
            "threshold": threshold,
            "severity": severity,
            "attack_type": attack_type,
            "transaction_id": None,
            "mitigation_rule_id": None,
            "status": "normal"
        }
        
        if not is_attack:
            logger.info(f"[{self.controller_id}] Traffic normal: {packet_count} packets (threshold: {threshold})")
            return result
        
        # Attack detected!
        logger.warning(f"[{self.controller_id}] 🚨 DDoS ATTACK DETECTED!")
        logger.warning(f"  Source: {source_ip} → Destination: {dest_ip}")
        logger.warning(f"  Packets: {packet_count} (Threshold: {threshold})")
        logger.warning(f"  Severity: {severity}/10")
        logger.warning(f"  Attack Type: {attack_type}")
        
        # Create alert
        alert_id = f"alert_{uuid.uuid4().hex[:8]}"
        alert = DDoSAlert(
            alert_id=alert_id,
            timestamp=datetime.now().timestamp(),
            switch_id=switch_id,
            source_ip=source_ip,
            dest_ip=dest_ip,
            packet_count=packet_count,
            severity=severity,
            attack_type=attack_type,
            detected_by=self.controller_id
        )
        self.ddos_alerts.append(alert)
        
        # Step 1: Report to blockchain
        transaction = {
            "id": f"tx_{uuid.uuid4().hex[:8]}",
            "type": "attack_report",
            "source_ip": source_ip,
            "target_ip": dest_ip,
            "attack_type": attack_type,
            "severity": severity,
            "timestamp": int(datetime.now().timestamp()),
            "reporter_id": self.controller_id,
            "signature": f"sig_{uuid.uuid4().hex[:8]}",
            "evidence": f"Detected {packet_count} packets on switch {switch_id}"
        }
        
        tx_result = await self.blockchain_client.submit_transaction(transaction)
        if tx_result["success"]:
            result["transaction_id"] = transaction["id"]
            alert.transaction_id = transaction["id"]
            logger.info(f"  ✅ Reported to blockchain: {transaction['id']}")
        else:
            logger.error(f"  ❌ Failed to report to blockchain: {tx_result.get('error')}")
        
        # Step 2: Create mitigation rule
        action = self._determine_action(severity)
        rule_id = f"rule_{uuid.uuid4().hex[:8]}"
        
        flow_rule = {
            "id": rule_id,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "action": action,
            "priority": 150 + severity,
            "expiry": int(datetime.now().timestamp()) + 3600,
            "created_by": self.controller_id,
            "validated": False
        }
        
        rule_result = await self.blockchain_client.submit_flow_rule(flow_rule)
        if rule_result["success"]:
            result["mitigation_rule_id"] = rule_id
            result["status"] = "mitigated"
            alert.mitigated = True
            alert.mitigation_rule_id = rule_id
            logger.info(f"  ✅ Mitigation rule created: {rule_id}")
            logger.info(f"  ✅ Action: {action} (Priority: {flow_rule['priority']})")
        else:
            result["status"] = "detection_only"
            logger.error(f"  ❌ Failed to create mitigation rule: {rule_result.get('error')}")
        
        # Step 3: Install flow on switch
        await self._install_flow_on_switch(switch_id, source_ip, dest_ip, action, flow_rule['priority'])
        
        return result
    
    def _calculate_severity(self, packet_count: int, threshold: int) -> int:
        """Calculate attack severity from 1-10"""
        if packet_count <= threshold:
            return 0
        
        ratio = min(packet_count / threshold, 10)
        severity = max(1, int(ratio))
        return min(severity, 10)
    
    def _determine_action(self, severity: int) -> str:
        """Determine mitigation action based on severity"""
        if severity <= 3:
            return "RATE_LIMIT"
        elif severity <= 6:
            return "RATE_LIMIT"
        else:
            return "BLOCK"
    
    async def _install_flow_on_switch(
        self,
        switch_id: str,
        source_ip: str,
        dest_ip: str,
        action: str,
        priority: int
    ):
        """Install flow rule on OpenFlow switch"""
        flow_id = f"flow_{uuid.uuid4().hex[:8]}"
        
        flow_entry = FlowEntry(
            flow_id=flow_id,
            match_fields={"source_ip": source_ip, "dest_ip": dest_ip},
            actions=[{"type": action.lower()}],
            priority=priority,
            switch_id=switch_id,
            timestamp=datetime.now().timestamp()
        )
        
        self.flows[flow_id] = flow_entry
        logger.info(f"  ✅ Flow installed on switch {switch_id}: {flow_id}")
    
    async def create_security_policy(
        self,
        source_ip: str,
        dest_ip: str,
        policy_type: PolicyType,
        threshold: int = 1000,
        action: Dict = None
    ) -> SecurityPolicy:
        """Create security policy and submit to blockchain"""
        policy_id = f"policy_{uuid.uuid4().hex[:8]}"
        
        if action is None:
            action = {"type": "drop"}
        
        policy = SecurityPolicy(
            policy_id=policy_id,
            policy_type=policy_type,
            source_ip=source_ip,
            dest_ip=dest_ip,
            threshold=threshold,
            action=action,
            timestamp=datetime.now().timestamp(),
            created_by=self.controller_id
        )
        
        # Submit to blockchain
        tx_hash = await self.blockchain_client.submit_policy(policy)
        policy.blockchain_hash = tx_hash
        
        self.policies[policy_id] = policy
        logger.info(f"[{self.controller_id}] Created policy: {policy_id}")
        
        return policy
    
    def get_statistics(self) -> Dict:
        """Get controller statistics"""
        return {
            "controller_id": self.controller_id,
            "role": self.role.value,
            "is_active": self.is_active,
            "switches_managed": len(self.switches_managed),
            "total_alerts": len(self.ddos_alerts),
            "mitigated_attacks": sum(1 for a in self.ddos_alerts if a.mitigated),
            "policies_created": len(self.policies),
            "flows_installed": len(self.flows),
            "version": self.version
        }

# ============ Multi-Controller Manager ============

class MultiControllerManager:
    """Manages multiple SDN controllers with blockchain integration"""
    
    def __init__(self, blockchain_host: str = "localhost", blockchain_port: int = 9090):
        self.controllers: Dict[str, SDNController] = {}
        self.blockchain_client = BlockchainClient(blockchain_host, blockchain_port)
    
    async def initialize(self):
        """Initialize blockchain client"""
        await self.blockchain_client.initialize()
        
        # Check blockchain health
        health = await self.blockchain_client.check_health()
        if health:
            logger.info("✅ Connected to blockchain successfully")
        else:
            logger.warning("⚠️  Blockchain connection failed - running in offline mode")
    
    async def close(self):
        """Close all connections"""
        await self.blockchain_client.close()
    
    def add_controller(
        self,
        controller_id: str,
        role: ControllerRole,
        port: int
    ) -> SDNController:
        """Add a new controller"""
        controller = SDNController(
            controller_id=controller_id,
            role=role,
            port=port,
            blockchain_client=self.blockchain_client
        )
        self.controllers[controller_id] = controller
        logger.info(f"Added controller: {controller_id} ({role.value})")
        return controller
    
    def peer_controllers(self):
        """Establish peer connections between controllers"""
        controller_list = list(self.controllers.values())
        for i, controller in enumerate(controller_list):
            for j, peer in enumerate(controller_list):
                if i != j:
                    controller.register_peer(
                        peer.controller_id,
                        f"http://localhost:{peer.port}"
                    )
    
    async def register_all_controllers(self):
        """Register all controllers with blockchain"""
        for controller in self.controllers.values():
            success = await self.blockchain_client.register_controller(
                controller.controller_id,
                controller.role.value
            )
            if success:
                logger.info(f"✅ Registered {controller.controller_id} with blockchain")
            else:
                logger.warning(f"⚠️  Failed to register {controller.controller_id}")
    
    def get_controller(self, controller_id: str) -> Optional[SDNController]:
        """Get controller by ID"""
        return self.controllers.get(controller_id)
    
    def get_all_statistics(self) -> List[Dict]:
        """Get statistics for all controllers"""
        return [c.get_statistics() for c in self.controllers.values()]

# ============ Integration API Server ============

class IntegrationAPIServer:
    """REST API server for web interface integration"""
    
    def __init__(
        self,
        manager: MultiControllerManager,
        port: int = 8888
    ):
        self.manager = manager
        self.port = port
        self.app = web.Application()
        self._setup_routes()
    
    def _setup_routes(self):
        """Setup API routes"""
        self.app.router.add_post("/detect", self.handle_detect)
        self.app.router.add_get("/status", self.handle_status)
        self.app.router.add_get("/metrics", self.handle_metrics)
        self.app.router.add_get("/health", self.handle_health)
        self.app.router.add_get("/controllers", self.handle_controllers)
        
        # Enable CORS
        self.app.middlewares.append(self.cors_middleware)
    
    @web.middleware
    async def cors_middleware(self, request, handler):
        """CORS middleware"""
        if request.method == "OPTIONS":
            response = web.Response()
        else:
            response = await handler(request)
        
        response.headers['Access-Control-Allow-Origin'] = '*'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type'
        return response
    
    async def handle_detect(self, request):
        """Handle DDoS detection request"""
        try:
            data = await request.json()
            
            controller_id = data.get("controller_id", "ctrl_primary_01")
            controller = self.manager.get_controller(controller_id)
            
            if not controller:
                return web.json_response(
                    {"error": f"Controller {controller_id} not found"},
                    status=404
                )
            
            result = await controller.detect_ddos_attack(
                switch_id=data.get("switch_id", "s1"),
                source_ip=data.get("source_ip"),
                dest_ip=data.get("dest_ip"),
                packet_count=data.get("packet_count", 0),
                threshold=data.get("threshold", 1000),
                attack_type=data.get("attack_type", "traffic_spike")
            )
            
            return web.json_response(result)
        except Exception as e:
            logger.error(f"Detection error: {e}")
            return web.json_response({"error": str(e)}, status=400)
    
    async def handle_status(self, request):
        """Get system status"""
        try:
            stats = self.manager.get_all_statistics()
            blockchain_status = await self.manager.blockchain_client.get_blockchain_status()
            
            # Aggregate alerts from all controllers
            all_alerts = []
            total_detections = 0
            total_mitigations = 0
            
            for controller in self.manager.controllers.values():
                all_alerts.extend(controller.ddos_alerts)
                total_detections += len(controller.ddos_alerts)
                total_mitigations += sum(1 for a in controller.ddos_alerts if a.mitigated)
            
            # Get recent attacks
            recent_attacks = sorted(all_alerts, key=lambda x: x.timestamp, reverse=True)[:10]
            recent_attacks_data = [
                {
                    "source_ip": a.source_ip,
                    "dest_ip": a.dest_ip,
                    "severity": a.severity,
                    "attack_type": a.attack_type,
                    "mitigated": a.mitigated,
                    "timestamp": datetime.fromtimestamp(a.timestamp).isoformat()
                }
                for a in recent_attacks
            ]
            
            return web.json_response({
                "total_detections": total_detections,
                "total_mitigations": total_mitigations,
                "controllers": stats,
                "blockchain_status": blockchain_status,
                "network_metrics": blockchain_status.get("network_state", {}),
                "recent_attacks": recent_attacks_data
            })
        except Exception as e:
            logger.error(f"Status error: {e}")
            return web.json_response({"error": str(e)}, status=500)
    
    async def handle_metrics(self, request):
        """Get network metrics"""
        try:
            blockchain_status = await self.manager.blockchain_client.get_blockchain_status()
            return web.json_response(blockchain_status.get("network_state", {}))
        except Exception as e:
            logger.error(f"Metrics error: {e}")
            return web.json_response({"error": str(e)}, status=500)
    
    async def handle_health(self, request):
        """Health check"""
        blockchain_health = await self.manager.blockchain_client.check_health()
        return web.json_response({
            "status": "healthy" if blockchain_health else "degraded",
            "blockchain_connected": blockchain_health,
            "controllers_active": len(self.manager.controllers),
            "timestamp": datetime.now().isoformat()
        })
    
    async def handle_controllers(self, request):
        """Get all controllers info"""
        stats = self.manager.get_all_statistics()
        return web.json_response({"controllers": stats})
    
    async def start(self):
        """Start the API server"""
        runner = web.AppRunner(self.app)
        await runner.setup()
        site = web.TCPSite(runner, "localhost", self.port)
        await site.start()
        logger.info(f"🌐 Integration API started on http://localhost:{self.port}")
        logger.info(f"   Available endpoints:")
        logger.info(f"   - POST /detect     : DDoS detection and mitigation")
        logger.info(f"   - GET  /status     : System status and statistics")
        logger.info(f"   - GET  /metrics    : Network performance metrics")
        logger.info(f"   - GET  /health     : Health check")
        logger.info(f"   - GET  /controllers: Controller information")

# ============ Main Application ============

async def main():
    """Main application entry point"""
    
    print("╔════════════════════════════════════════════════════════════╗")
    print("║        SecureD-GIoT Multi-Controller SDN System            ║")
    print("║     with Blockchain Integration & DDoS Mitigation          ║")
    print("╚════════════════════════════════════════════════════════════╝")
    print()
    
    # Initialize manager
    manager = MultiControllerManager(blockchain_host="localhost", blockchain_port=9090)
    await manager.initialize()
    
    # Create controllers
    print("📡 Initializing SDN Controllers...")
    primary = manager.add_controller("ctrl_primary_01", ControllerRole.PRIMARY, 8001)
    backup = manager.add_controller("ctrl_backup_01", ControllerRole.BACKUP, 8002)
    secondary = manager.add_controller("ctrl_secondary_01", ControllerRole.SECONDARY, 8003)
    
    # Assign switches
    primary.add_switch("s1")
    primary.add_switch("s2")
    backup.add_switch("s3")
    secondary.add_switch("s4")
    
    # Establish peering
    manager.peer_controllers()
    
    # Register with blockchain
    await manager.register_all_controllers()
    
    # Start API server
    api_server = IntegrationAPIServer(manager, port=8888)
    await api_server.start()
    
    print()
    print("✅ System Ready!")
    print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    print("📊 System Components:")
    print("   1. Blockchain (Go)        → http://localhost:9090")
    print("   2. Integration API        → http://localhost:8888")
    print("   3. SDN Controllers:")
    print("      • Primary Controller   → ctrl_primary_01 (switches: s1, s2)")
    print("      • Backup Controller    → ctrl_backup_01 (switches: s3)")
    print("      • Secondary Controller → ctrl_secondary_01 (switches: s4)")
    print()
    print("🧪 Testing:")
    print("   1. Open test.html in your browser")
    print("   2. Submit DDoS attack simulations")
    print("   3. View real-time detection and mitigation")
    print()
    print("🔗 Integration Flow:")
    print("   Web UI → Integration API (8888) → SDN Controller → Blockchain (9090)")
    print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    print()
    print("⏹️  Press Ctrl+C to stop...")
    print()
    
    # Run simulation test
    print("🧪 Running simulation test...")
    result = await primary.detect_ddos_attack(
        switch_id="s1",
        source_ip="192.168.1.100",
        dest_ip="10.0.0.5",
        packet_count=5000,
        threshold=1000,
        attack_type="syn_flood"
    )
    
    print(f"✅ Simulation complete: Attack {'detected and mitigated' if result['detected'] else 'not detected'}")
    print()
    
    # Keep running
    try:
        await asyncio.Event().wait()
    except KeyboardInterrupt:
        print("\n\n🛑 Shutting down SDN system...")
        await manager.close()
        print("Goodbye! 👋")

if __name__ == "__main__":
    asyncio.run(main())
