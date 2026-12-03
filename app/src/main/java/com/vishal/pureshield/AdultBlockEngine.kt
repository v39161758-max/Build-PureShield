package com.vishal.pureshield

object AdultBlockEngine {

    private val safeWhitelist = setOf(
        "sussex", "essex", "middlesex", "wessex", "sexton", "sextant",
        "analysis", "analyst", "analytical", "cockpit", "hancock", "peacock",
        "scunthorpe", "arsenal", "assassin", "classic", "passage", "compass"
    )

    private val blockedTlds = setOf(
        ".xxx", ".porn", ".adult", ".sex", ".sexy", ".cam", ".webcam", ".tube"
    )

    private val blockedDomains = setOf(
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
        "youporn.com", "tube8.com", "spankbang.com", "eporner.com", "hqporner.com",
        "beeg.com", "tnaflix.com", "drtuber.com", "nuvid.com", "sunporno.com",
        "porn.com", "sex.com", "brazzers.com", "bangbros.com", "realitykings.com",
        "naughtyamerica.com", "onlyfans.com", "fansly.com", "chaturbate.com",
        "livejasmin.com", "bongacams.com", "stripchat.com", "cam4.com", "myfreecams.com",
        "camsoda.com", "rule34.xxx", "nhentai.net", "hanime.tv", "hentaihaven.xxx",
        "fakku.net", "e-hentai.org", "gelbooru.com", "danbooru.donmai.us",
        "literotica.com", "xnxx.tv", "xhamster.desi", "xhamster19.com", "xvideos2.com",
        "pornhubpremium.com", "youjizz.com", "motherless.com", "heavy-r.com",
        "efukt.com", "daftsex.com", "ixxx.com", "ok.xxx", "porntrex.com",
        "thumbzilla.com", "vporn.com", "xtube.com", "keezmovies.com", "extremetube.com"
    )

    private val blockedKeywords = listOf(
        "pornhub", "xvideos", "xnxx", "xhamster", "redtube", "youporn", "spankbang",
        "eporner", "brazzers", "bangbros", "chaturbate", "stripchat", "bongacams",
        "livejasmin", "onlyfans", "hentai", "rule34", "nhentai", "camgirl", "livecam",
        "sexvideo", "sexvideos", "pornvideo", "pornvideos", "freeporn", "hdporn",
        "desiporn", "desisex", "indiansex", "indianporn", "mallusex", "bhabhisex",
        "auntysex", "xxxvideo", "xxxvideos", "xxxhd", "pornsite", "adultvideo",
        "nsfw", "milf", "blowjob", "handjob", "creampie", "gangbang", "threesome",
        "analporn", "lesbianporn", "gayporn", "shemale", "transporn", "escortservice",
        "callgirl", "nudevideo", "nudegirl", "nakedgirl", "erotica", "softcore", "hardcoreporn"
    )

    fun isAdultDomain(rawDomain: String): Boolean {
        val domain = rawDomain.lowercase().trim().trimEnd('.')
        if (domain.isEmpty()) return false
        if (safeWhitelist.any { domain.contains(it) }) return false
        if (blockedTlds.any { domain.endsWith(it) }) return true
        for (blocked in blockedDomains) {
            if (domain == blocked || domain.endsWith(".$blocked")) return true
        }
        if (blockedKeywords.any { domain.contains(it) }) return true
        return false
    }

    fun containsAdultContent(rawText: String): Boolean {
        val text = rawText.lowercase().trim()
        if (text.length < 3) return false
        if (safeWhitelist.any { text.contains(it) }) return false
        if (blockedTlds.any { text.contains(it) }) return true
        if (blockedDomains.any { text.contains(it) }) return true
        if (blockedKeywords.any { text.contains(it) }) return true
        return false
    }
}

