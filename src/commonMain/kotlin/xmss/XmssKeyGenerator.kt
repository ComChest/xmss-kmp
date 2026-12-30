package xmss

import kotlin.random.Random

/**
 * Pure Kotlin Multiplatform XMSS public-key generation (educational / reference).
 *
 * Implements the core of XMSS-SHA2_10_256 style key generation (h = 10, n = 32, w = 16)
 * from RFC 8391 concepts: WOTS+ leaves + Merkle tree with randomized hashing.
 *
 * **Not production-ready / not audited.** Suitable for research, testing, and
 * understanding key generation. Full signing state management is not included.
 *
 * Works on JVM and Kotlin/Native.
 */
class XmssKeyGenerator(
    private val height: Int = 10,          // tree height h (2^h leaves)
    private val n: Int = 32                // hash output length in bytes
) {
    private val leafCount: Int = 1 shl height
    private val w: Int = 16
    private val len1: Int = 8 * n / log2(w)
    private val len2: Int = log2(len1 * (w - 1)) / log2(w) + 1
    private val len: Int = len1 + len2

    /**
     * Generates an XMSS key pair and returns the public key.
     * Public key format (simplified): root (n bytes) || pkSeed (n bytes)
     */
    fun generatePublicKey(random: Random = Random.Default): ByteArray {
        val skSeed = random.nextBytes(n)
        val pkSeed = random.nextBytes(n)
        val root = computeRoot(skSeed, pkSeed)
        return root + pkSeed
    }

    /**
     * Full key generation returning both private seed material and public key.
     */
    fun generateKeyPair(random: Random = Random.Default): KeyPair {
        val skSeed = random.nextBytes(n)
        val skPrf = random.nextBytes(n)
        val pkSeed = random.nextBytes(n)
        val root = computeRoot(skSeed, pkSeed)
        return KeyPair(
            privateSeed = skSeed,
            skPrf = skPrf,
            publicKey = root + pkSeed,
            height = height
        )
    }

    private fun computeRoot(skSeed: ByteArray, pkSeed: ByteArray): ByteArray {
        val leaves = Array(leafCount) { i ->
            val adrs = Address(leafIndex = i)
            val wotsPk = wotsPublicKey(skSeed, pkSeed, adrs)
            lTree(wotsPk, pkSeed, adrs)
        }
        return merkleRoot(leaves, pkSeed)
    }

    private fun wotsPublicKey(skSeed: ByteArray, pkSeed: ByteArray, adrs: Address): Array<ByteArray> {
        val pk = Array(len) { ByteArray(n) }
        for (i in 0 until len) {
            adrs.setChainAddress(i)
            var node = prf(skSeed, adrs.toBytes())
            for (j in 0 until (w - 1)) {
                adrs.setHashAddress(j)
                node = chain(node, pkSeed, adrs)
            }
            pk[i] = node
        }
        return pk
    }

    private fun chain(input: ByteArray, seed: ByteArray, adrs: Address): ByteArray {
        val key = prf(seed, adrs.toBytes())
        val bitmask = prf(seed, adrs.copy(hashAddress = adrs.hashAddress + 1).toBytes())
        val xored = ByteArray(n) { i -> (input[i].toInt() xor bitmask[i].toInt()).toByte() }
        return Sha256.hash(key + xored)
    }

    private fun lTree(wotsPk: Array<ByteArray>, seed: ByteArray, adrs: Address): ByteArray {
        var nodes = wotsPk.toMutableList()
        var height = 0
        while (nodes.size > 1) {
            val next = mutableListOf<ByteArray>()
            adrs.setTreeHeight(height)
            for (i in nodes.indices step 2) {
                if (i + 1 < nodes.size) {
                    adrs.setTreeIndex(i / 2)
                    next += randHash(nodes[i], nodes[i + 1], seed, adrs)
                } else {
                    next += nodes[i]
                }
            }
            nodes = next
            height++
        }
        return nodes[0]
    }

    private fun merkleRoot(leaves: Array<ByteArray>, seed: ByteArray): ByteArray {
        var level = leaves
        var height = 0
        while (level.size > 1) {
            val next = Array(level.size / 2) { i ->
                val adrs = Address(treeHeight = height, treeIndex = i)
                randHash(level[i * 2], level[i * 2 + 1], seed, adrs)
            }
            level = next
            height++
        }
        return level[0]
    }

    private fun randHash(left: ByteArray, right: ByteArray, seed: ByteArray, adrs: Address): ByteArray {
        val key = prf(seed, adrs.toBytes())
        val bitmaskLeft = prf(seed, adrs.copy(hashAddress = 0).toBytes())
        val bitmaskRight = prf(seed, adrs.copy(hashAddress = 1).toBytes())
        val leftX = ByteArray(n) { i -> (left[i].toInt() xor bitmaskLeft[i].toInt()).toByte() }
        val rightX = ByteArray(n) { i -> (right[i].toInt() xor bitmaskRight[i].toInt()).toByte() }
        return Sha256.hash(key + leftX + rightX)
    }

    private fun prf(key: ByteArray, input: ByteArray): ByteArray {
        // Simple PRF: SHA-256(key || input) truncated/padded to n
        val full = Sha256.hash(key + input)
        return full.copyOf(n)
    }

    private fun log2(x: Int): Int = 32 - x.countLeadingZeroBits() - 1

    data class KeyPair(
        val privateSeed: ByteArray,
        val skPrf: ByteArray,
        val publicKey: ByteArray,
        val height: Int
    )

    private data class Address(
        var layer: Int = 0,
        var tree: Long = 0L,
        var type: Int = 0,
        var leafIndex: Int = 0,
        var chainAddress: Int = 0,
        var hashAddress: Int = 0,
        var treeHeight: Int = 0,
        var treeIndex: Int = 0
    ) {
        fun setChainAddress(v: Int) { chainAddress = v }
        fun setHashAddress(v: Int) { hashAddress = v }
        fun setTreeHeight(v: Int) { treeHeight = v }
        fun setTreeIndex(v: Int) { treeIndex = v }
        fun copy(hashAddress: Int = this.hashAddress) = Address(
            layer, tree, type, leafIndex, chainAddress, hashAddress, treeHeight, treeIndex
        )

        fun toBytes(): ByteArray {
            val out = ByteArray(32)
            // Simplified address encoding (sufficient for pure keygen demo)
            out[0] = layer.toByte()
            out[4] = (tree ushr 24).toByte()
            out[5] = (tree ushr 16).toByte()
            out[6] = (tree ushr 8).toByte()
            out[7] = tree.toByte()
            out[11] = type.toByte()
            out[15] = leafIndex.toByte()
            out[19] = chainAddress.toByte()
            out[23] = hashAddress.toByte()
            out[27] = treeHeight.toByte()
            out[31] = treeIndex.toByte()
            return out
        }
    }
}

/** Convenience top-level function */
fun generateXmssPublicKey(height: Int = 10, random: Random = Random.Default): ByteArray {
    return XmssKeyGenerator(height).generatePublicKey(random)
}
