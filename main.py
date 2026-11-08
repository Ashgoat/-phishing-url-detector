from detector import analyser_url

url = "http:///login"
score, niveau = analyser_url(url)

print("Score :", score)
print("Niveau de risque :", niveau)