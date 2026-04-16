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

def decrypt(ct,key):
    k1,k2=generate_keys(key)
    ct=permute(ct,IP)
    temp=fk(ct,k2)          
    temp=temp[4:]+temp[:4]  
    temp=fk(temp,k1)
    pt=permute(temp,IP_INV)
    return pt

receiver=socket.socket()
receiver.bind(("localhost",7000))
receiver.listen(1)
conn,addr=receiver.accept()
data=conn.recv(1024).decode()
ct,key=data.split("|")
print("Received ciphertext:", ct)
pt=decrypt(ct,key)
print("Decrypted plaintext:", pt)
conn.close()
receiver.close()