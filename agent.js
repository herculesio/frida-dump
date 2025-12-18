rpc.exports = {
    findmodulebyname: function(name) {
        return Process.findModuleByName(name);
    },
    getmodulesections(name) {
        const module = Process.findModuleByName(name);
        if (!module) return null;

        return module.enumerateSections();
    },
    dumpsection(address, size) {
        return ptr(address).readByteArray(size);
    },
    platform: function() {
        return Process.platform;
    }
}