import socket

P10 = [3,5,2,7,4,10,1,9,8,6]
P8  = [6,3,7,4,8,5,10,9]

IP  = [2,6,3,1,4,8,5,7]
IP_INV = [4,1,3,5,7,2,8,6]

EP  = [4,1,2,3,2,3,4,1]
P4  = [2,4,3,1]

S0 = [[[1,0,3,2],
       [3,2,1,0],
       [0,2,1,3],
       [3,1,3,2]]]

S1 = [[[0,1,2,3],
       [2,0,1,3],
       [3,0,1,0],
       [2,1,0,3]]]

def permute(bits,table):
    return ''.join(bits[i-1] for i in table)

def left_shift(bits):
    return bits[1:]+bits[0]

def xor(a,b):
    return ''.join(str(int(x)^int(y)) for x,y in zip(a,b))

def sbox(bits,box):
    row=int(bits[0]+bits[3],2)
    col=int(bits[1:3],2)
    return format(box[0][row][col],'02b')

def generate_keys(key):
    key=permute(key,P10)
    left,right=key[:5],key[5:]
    left=left_shift(left)
    right=left_shift(right)
    k1=permute(left+right,P8)
    left=left_shift(left)
    right=left_shift(right)
    k2=permute(left+right,P8)
    return k1,k2

def fk(bits,key):
    left,right=bits[:4],bits[4:]
    ep=permute(right,EP)
    x=xor(ep,key)
    left_s=sbox(x[:4],S0)
    right_s=sbox(x[4:],S1)
    p4=permute(left_s+right_s,P4)
    left=xor(left,p4)
    return left+right

def encrypt(pt,key):
    k1,k2=generate_keys(key)
    print("K1:",k1)
    print("K2:",k2)
    pt=permute(pt,IP)
    temp=fk(pt,k1)
    temp=temp[4:]+temp[:4]  
    temp=fk(temp,k2)
    ct=permute(temp,IP_INV)
    return ct

pt=input("Enter 8-bit plaintext: ")
key=input("Enter 10-bit key: ")
ct=encrypt(pt,key)
print("Ciphertext sent is:",ct)
sender=socket.socket()
sender.connect(("localhost",7000))
data=ct+"|"+key
sender.send(data.encode())
sender.close()