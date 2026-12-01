"""Termos recusados no nome do time e no nome do autor da galeria (ofensas e slurs óbvios, em português e inglês).

Escritos sem acento e em minúsculas; a comparação é por palavra inteira (o plural em "s" também cai).
"""

PALAVRAS_BLOQUEADAS = frozenset("""
arrombada arrombado bicha boceta boiola buceta caralho cuzao cuzona estuprador estupro fdp filhadaputa mongoloide
piroca punheta puta putinha retardada retardado sapatao traveco vagabunda viadao viadinho viado vsf vtnc

asshole bitch chink cunt fag faggot fuck fucker fucking hitler kike motherfucker nazi nigga nigger paki porn rape
rapist retard retarded slut tranny wetback whore
""".split())
