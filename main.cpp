#include <iostream>
#include <string>
#include <vector>
#include "sha.h"
#include <cryptlib.h>
#include <hex.h>
#include <filters.h>
#include <ctime>
#include <eccrypto.h>   // for ECDSA, ECP, etc.
#include <osrng.h>      // for AutoSeededRandomPool
#include <oids.h>       // for ASN1::secp256k1 curve

using ECDSA = CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>;


std::string computeSHA256(const std::vector<unsigned char> &data){
    CryptoPP::SHA256 hash;

    std::string digest;

    CryptoPP::StringSource(data.data(), data.size(), true,
        new CryptoPP::HashFilter(hash,
            new CryptoPP::HexEncoder(
                new CryptoPP::StringSink(digest),
                false
            )
        )
    );
    return digest;
}

class Wallet {
public:
    ECDSA::PrivateKey priv;
    ECDSA::PublicKey pub;

    Wallet(){
        CryptoPP::AutoSeededRandomPool prng;

        this->priv.Initialize(prng, CryptoPP::ASN1::secp256k1());
        this->priv.MakePublicKey(this->pub);
        ///std::cout << prng;
    }

    std::string Sign(const std::string &message){
        CryptoPP::AutoSeededRandomPool prng;

        std::string signature;
        CryptoPP::StringSource(message, true, 
            new CryptoPP::SignerFilter(prng, 
                ECDSA::Signer(priv,
                    new CryptoPP::StringSink(signature)
                )
            )
        );
        return signature;
    }
};

std::vector<unsigned char> HexToBytes(const std::string &hex){
    std::vector<unsigned char> bytes;

    CryptoPP::VectorSink sink(bytes);

    CryptoPP::StringSource(hex, true, 
        new CryptoPP::HexDecoder(
            new CryptoPP::Redirector(sink)
        )
    );
    return bytes;
}

void AppendStr(std::vector<unsigned char>& out, const std::string &s){
    out.insert(out.end(), s.begin(), s.end());
}

class Block{
private:
    

public:
   struct TRANSACTION_STRUCT{
        ECDSA::PublicKey senderPublicKey;
        ECDSA::PublicKey receiverPublicKey;
        int amount;
        std::string signature;
    };

    int index;
    int nonce;
    std::string timestamp;
    std::vector<TRANSACTION_STRUCT> transactions;
    std::string previous_hash;
    std::string hash;

    Block(int idx, std::vector<TRANSACTION_STRUCT> tra, std::string prevHash){
        this->index = idx;
        this->nonce = 0;
        this->timestamp = std::to_string(std::time(nullptr));
        this->transactions = std::move(tra);
        this->previous_hash = prevHash;
        std::vector<unsigned char> Combine_data;

        AppendStr(Combine_data, std::to_string(index));
        AppendStr(Combine_data, std::to_string(nonce));
        AppendStr(Combine_data, timestamp);
        for(auto it : tra){
            ///AppendStr(Combine_data, it.sender);
            ///AppendStr(Combine_data, it.receiver);
            AppendStr(Combine_data, std::to_string(it.amount));
        }
        AppendStr(Combine_data, prevHash);

        this->hash = computeSHA256(Combine_data);
    }

    std::string RecomputeHash(){
        std::vector<unsigned char> Combine_data;

        AppendStr(Combine_data, std::to_string(index));
        AppendStr(Combine_data, std::to_string(nonce));
        AppendStr(Combine_data, timestamp);
        for(auto it : transactions){
            ///AppendStr(Combine_data, it.sender);
            ///AppendStr(Combine_data, it.receiver);
            AppendStr(Combine_data, std::to_string(it.amount));
        }
        AppendStr(Combine_data, previous_hash);

        return computeSHA256(Combine_data);
    }

    void MineBlock(const int &difficulty){
        std::string target (difficulty, '0');

        while(hash.substr(0, difficulty) != target){
            ++nonce;
            hash = RecomputeHash();
            std::cout << nonce << " ";
        }
    }

};

class Blockchain{
private:
    int difficulty = 4;
    bool VerifySignature(const std::string &message, 
                        const std::string &signature,
                        const ECDSA::PublicKey &pubKey

    ){
        ECDSA::Verifier verifier(pubKey);

        bool result = false;
        CryptoPP::StringSource ss(message + signature, true,
            new CryptoPP::SignatureVerificationFilter(verifier,
                new CryptoPP::ArraySink((CryptoPP::byte*)&result, sizeof(result))
            )
        );
        return result;
    }
public:
    std::vector<Block> chain;
    std::vector<Block::TRANSACTION_STRUCT> transactions_pending;

    Blockchain(){
        chain.push_back(Genesis_Block());
    }
    Block Genesis_Block(){
        return Block(0, {}, "0");
    }
    void AddBlock(){
        Block new_Block(chain.size(), transactions_pending, chain.back().hash);
        new_Block.MineBlock(difficulty);
        chain.push_back(new_Block);
        transactions_pending.clear();
    }
    void AddTransaction(const Block::TRANSACTION_STRUCT &transaction){
        std::string message = transaction.receiverPublicKey + std::to_string(transaction.amount);
        
        if(!VerifySignature(message, transaction.signature, transaction.senderPublicKey)){
            std::cout << "Invalid Signature/n";
            return ;
        }
        transactions_pending.push_back(transaction);
    }

    void PrintChain(){
        for(auto block : chain){
            std::cout << block.index << "\n";
            std::cout << block.timestamp << "\n";
            for(auto it : block.transactions){
                ///std::cout << it.sender << " ";
                ///std::cout << it.receiver << " ";
                std::cout << it.amount << "\n";
            }
            std::cout << block.previous_hash << "\n";
            std::cout << block.hash << "\n\n";
        }
    }

    bool ValidateChain(){
        const auto First = chain.begin();
        if(First->hash != First->RecomputeHash()) return false;

        for(auto it = chain.begin() + 1; it != chain.end(); ++it){
            auto prev = it - 1;

            if(it->hash != it->RecomputeHash()) return false;
            if(prev->hash != it->previous_hash) return false;
        }
        return true;
    }
};

int main(){
    Blockchain bc;

    ///bc.AddTransaction({ Block::TRANSACTION_STRUCT{"A", "B", 45}});
    ///bc.AddTransaction({ Block::TRANSACTION_STRUCT{"C", "A", 20}});

    bc.AddBlock();

    bc.PrintChain();
    return 0;
}