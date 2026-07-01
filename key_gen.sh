# Genera la chiave privata
openssl ecparam -name prime256v1 -genkey -noout -out server_privKc.pem
# Estrae la chiave pubblica (questa andrà data anche al Client)
openssl ec -in server_privKc.pem -pubout -out server_pubKc.pem

# Genera la chiave privata
openssl ecparam -name prime256v1 -genkey -noout -out server_privKts.pem
# Estrae la chiave pubblica (questa andrà data anche al Client)
openssl ec -in server_privKts.pem -pubout -out server_pubKts.pem