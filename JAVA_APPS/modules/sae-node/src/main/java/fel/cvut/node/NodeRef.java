package fel.cvut.node;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable reference to a node, containing address information.
 */
public class NodeRef implements Serializable {
    
    private static final long serialVersionUID = 1L;
    
    private final Address address;
    private final String nodeId;
    
    public NodeRef(Address address, String nodeId) {
        this.address = Objects.requireNonNull(address, "address must not be null");
        String normalizedNodeId = Objects.requireNonNull(nodeId, "nodeId must not be null").trim();
        if (normalizedNodeId.isEmpty()) {
            throw new IllegalArgumentException("nodeId must not be blank");
        }
        this.nodeId = normalizedNodeId;
    }
    
    public Address getAddress() {
        return address;
    }
    
    public String getNodeId() {
        return nodeId;
    }
    
    @Override
    public String toString() {
        return "NodeRef[addr=" + address + ", id=" + nodeId + "]";
    }
    
    /** Equality uses {@code address} only. */
    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        NodeRef other = (NodeRef) obj;
        return address.compareTo(other.address) == 0;
    }
    
    @Override
    public int hashCode() {
        return address.hostname.hashCode() * 31 + address.port;
    }
}

